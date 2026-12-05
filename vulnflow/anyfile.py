"""The text in any input file, for the IOC address check (``ioc_archive.sweep_files``).

A file is recognised by its first bytes, not its name, and read as one or more *pieces*, each a
stream of text lines:

- plain text, whatever encodes its non-ASCII letters, and UTF-16 / UTF-32 ("Unicode") text;
- gzip, bzip2 and xz files: decompressed, then recognised again (a .tar.gz is a tar archive);
  Zstandard too where Python has it (3.14 and later);
- zip and tar archives: every file inside, recognised the same way, up to MAX_DEPTH layers deep;
- Excel (.xlsx, .xlsm), Word (.docx, .docm), PowerPoint (.pptx, .pptm) and OpenDocument files: a
  line per spreadsheet row or paragraph (plus comments and the documents' external links);
- Parquet: a line per row;
- anything else (packet captures, executables, .evtx, old .xls and .doc, databases, ...): the text
  written in it, plain or UTF-16, a line per run of printable characters.

Nothing in a file is run, fetched or written to disk. Archives are read in memory; XML is parsed
only by expat 2.6.0 or later, which refuses entity bombs (an older expat gets the plain-text scan).
Decompression stops at the allowance the readers use (``MAX_GZ_RATIO`` times the file's size, or
VULNSCOPE_MAX_GZ_BYTES), and a password-protected archive member is left closed.

Read 2026-12-05 for this: DuckDB's CSV reader (docs 1.5 and 2.0: utf-8, utf-16 (little-endian, the
byte-order mark is skipped) and latin-1; gzip and zstd), Python's zipfile, tarfile, gzip, bz2, lzma
and XML security notes, ECMA-376 Part 1 5th edition (SpreadsheetML cell types per the Open XML SDK
3.0.1 ``CellValues``), and OASIS OpenDocument 1.4 (October 2025).
"""
from __future__ import annotations

import bz2
import codecs
import gzip
import io
import lzma
import os
import re
import tarfile
import zipfile
import zlib
from dataclasses import dataclass
from typing import Generator, Iterator

HEAD = 1 << 16                     # bytes looked at to recognise a file
BLOCK = 8 << 20                    # bytes read at a time
MAX_DEPTH = 4                      # archives and compression layers inside one input file
MAX_MEMBERS = 10_000               # files read inside one input file
IN_MEMORY = 256 << 20              # a zip inside an archive is read into memory up to this size
LONGEST = 1 << 20                  # a line longer than this is read in parts

try:                               # Python 3.14+
    from compression import zstd as _zstd      # type: ignore[import-not-found]
except ImportError:                # pragma: no cover - depends on the Python version
    _zstd = None

try:
    import pyexpat
    SAFE_XML = pyexpat.version_info >= (2, 6, 0)
except ImportError:                # pragma: no cover
    SAFE_XML = False
if SAFE_XML:
    import xml.etree.ElementTree as ET


class TooBig(Exception):
    """The file expands past its allowance (a decompression bomb, or a limit set too low)."""


class Budget:
    """How many decompressed bytes one input file may still produce."""

    def __init__(self, limit: int):
        self.limit = limit
        self.left = limit
        self.files = 0                  # files read inside archives

    def take(self, n: int) -> None:
        self.left -= n
        if self.left < 0:
            size = f"{self.limit >> 20:,} MB" if self.limit >= 1 << 20 else f"{self.limit:,} bytes"
            raise TooBig(f"it expands to more than {size}; set VULNSCOPE_MAX_GZ_BYTES to allow more")


@dataclass
class Piece:
    """One stream of text lines: an on-disk file DuckDB reads (``disk``), or ``blocks`` read here."""
    name: str                       # shown in the report: "logs.zip/fw/traffic.log"
    unit: str = "line"              # what a hit is counted in: line, row, paragraph or string
    disk: str | None = None
    encoding: str = "latin-1"       # of ``disk``: latin-1 (any 8-bit text) or utf-16
    compression: str = "none"       # of ``disk``: none or gzip
    parquet: bool = False           # ``disk`` is a Parquet file: a line per row
    blocks: Iterator[bytes] | None = None   # text, lines ending in "\n" (or raw bytes when binary)
    binary: bool = False            # ``blocks`` are raw bytes: the text written in them is read
    skipped: str = ""               # why nothing was read


# -- recognising a file by its first bytes ----------------------------------------------------------

_DECOMPRESS = {"gzip", "bzip2", "xz", "zstd"}
_TEXT = {"text", "utf-16-le", "utf-16-be", "utf-32"}


def sniff(head: bytes) -> str:
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head[:3] == b"BZh" and head[3:4].isdigit() and head[4:10] in (b"1AY&SY", b"\x17rE8P\x90"):
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head[257:262] == b"ustar":
        return "tar"
    if head.startswith(b"PAR1"):
        return "parquet"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if head.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return "utf-32"
    if head.startswith(b"\xff\xfe"):
        return "utf-16-le"
    if head.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if b"\x00" not in head:
        return "text"
    # UTF-16 without a byte-order mark: mostly-ASCII text has its zero bytes on one side of each pair
    pairs = len(head) // 2
    even, odd = head[0:pairs * 2:2].count(0), head[1:pairs * 2:2].count(0)
    if odd > pairs * 0.3 and even <= odd * 0.02:
        return "utf-16-le"
    if even > pairs * 0.3 and odd <= even * 0.02:
        return "utf-16-be"
    return "binary"


# -- streams ----------------------------------------------------------------------------------------

class _Capped(io.RawIOBase):
    """A decompressed stream that counts what it produces against the file's budget."""

    def __init__(self, raw, budget: Budget):
        self._raw = raw
        self._budget = budget

    def readable(self):
        return True

    def read(self, n=-1):
        data = self._raw.read(n)
        self._budget.take(len(data))
        return data

    def readinto(self, b):
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)


class _Prefixed(io.RawIOBase):
    """A stream whose first bytes were already read to recognise it."""

    def __init__(self, head: bytes, raw):
        self._head = head
        self._raw = raw

    def readable(self):
        return True

    def read(self, n=-1):
        if self._head:
            if n is None or n < 0:
                data, self._head = self._head + self._raw.read(), b""
                return data
            data, self._head = self._head[:n], self._head[n:]
            return data
        return self._raw.read(n)

    def readinto(self, b):
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)


class _Decoded(io.RawIOBase):
    """UTF-16 or UTF-32 text as UTF-8."""

    def __init__(self, raw, encoding: str):
        self._raw = raw
        self._decoder = codecs.getincrementaldecoder(encoding)(errors="replace")

    def readable(self):
        return True

    def read(self, n=-1):
        while True:
            data = self._raw.read(n if n and n > 0 else BLOCK)
            text = self._decoder.decode(data, final=not data)
            if text or not data:
                return text.encode("utf-8", "replace")


def _codec(kind: str, head: bytes) -> str:
    if kind == "utf-32":
        return "utf-32"
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"                         # the byte-order mark says which, and is dropped
    return "utf-16-le" if kind == "utf-16-le" else "utf-16-be"


# A block is cut at a line end, else after a byte that can't be part of an address written in
# plain or UTF-16 text (any byte but letters, digits, ".", ":", "%", "_" and zero), so none is split.
_KEEP = set(b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.:%_\x00")
_CUT = bytes(b if b in _KEEP else 10 for b in range(256))


def blocks(fh, text: bool) -> Iterator[bytes]:
    carry = b""
    while True:
        data = fh.read(BLOCK)
        if not data:
            break
        buf = carry + data if carry else data
        start = max(0, len(buf) - LONGEST)
        cut = buf.rfind(b"\n", start) if text else -1
        if cut < 0:
            cut = buf[start:].translate(_CUT).rfind(b"\n")
            cut = len(buf) - 1 if cut < 0 else start + cut
        yield buf[:cut + 1]
        carry = buf[cut + 1:]
    if carry:
        yield carry


def _line_blocks(lines: Iterator[str]) -> Iterator[bytes]:
    buf: list[bytes] = []
    size = 0
    for line in lines:
        data = line.replace("\r", " ").replace("\n", " ").encode("utf-8", "replace")
        buf.append(data)
        size += len(data) + 1
        if size >= BLOCK:
            yield b"\n".join(buf) + b"\n"
            buf, size = [], 0
    if buf:
        yield b"\n".join(buf) + b"\n"


def _label(name: str) -> str:
    """A name from inside an archive, safe to show: no control characters, not too long."""
    name = re.sub(r"[\x00-\x1f\x7f]", "?", name)
    return name if len(name) <= 240 else name[:120] + "..." + name[-117:]


def _open_decompressor(kind: str, fh):
    if kind == "gzip":
        return gzip.GzipFile(fileobj=fh, mode="rb")
    if kind == "bzip2":
        return bz2.BZ2File(fh)
    if kind == "xz":
        return lzma.LZMAFile(fh)
    return _zstd.ZstdFile(fh) if _zstd else None


# -- pieces -----------------------------------------------------------------------------------------

def pieces(path: str, budget: Budget) -> Generator[Piece, None, None]:
    """The pieces of text in the file at ``path``, read lazily: take each piece's blocks before
    asking for the next piece."""
    name = os.path.basename(path)
    try:
        with open(path, "rb") as fh:
            head = fh.read(HEAD)
    except OSError as exc:
        yield Piece(name, skipped=f"could not be opened ({exc.strerror or exc})")
        return
    kind = sniff(head)
    if kind in ("text", "utf-16-le"):              # DuckDB reads these where they are
        yield Piece(name, disk=path, encoding="latin-1" if kind == "text" else "utf-16")
        return
    if kind == "parquet":
        yield Piece(name, unit="row", disk=path, parquet=True)
        return
    if kind == "gzip":
        try:
            with gzip.open(path, "rb") as gz:
                inner = gz.read(HEAD)
        except (OSError, EOFError, zlib.error):
            inner = b""
        if inner and sniff(inner) in ("text", "utf-16-le"):
            yield Piece(name, disk=path, compression="gzip",
                        encoding="latin-1" if sniff(inner) == "text" else "utf-16")
            return
    with open(path, "rb") as fh:
        if kind == "zip":
            yield from _zip(fh, name, 1, budget)
        else:
            yield from _stream(fh, name, 0, budget)


def fallback(piece: Piece, budget: Budget) -> Piece:
    """An on-disk piece DuckDB could not read, read here instead: as text (decompressed and decoded
    as needed), or a Parquet file for the text written in it."""
    if piece.parquet:
        return Piece(piece.name, unit="string", blocks=_file_blocks(piece.disk, budget, binary=True), binary=True)
    return Piece(piece.name, unit=piece.unit, blocks=_file_blocks(piece.disk, budget, binary=False))


def _file_blocks(path, budget: Budget, binary: bool) -> Iterator[bytes]:
    with open(path, "rb") as fh:
        if binary:
            yield from blocks(fh, text=False)
            return
        for piece in _stream(fh, os.path.basename(path), 0, budget):
            if piece.blocks is not None:
                yield from piece.blocks
            return


def _stream(fh, name: str, depth: int, budget: Budget) -> Iterator[Piece]:
    """A readable binary stream, at its start (not necessarily seekable)."""
    head = fh.read(HEAD)
    kind = sniff(head)
    fh = _Prefixed(head, fh)
    if kind in _DECOMPRESS:
        if depth >= MAX_DEPTH:
            yield Piece(name, skipped="compressed or archived too many layers deep")
            return
        inner = _open_decompressor(kind, fh)
        if inner is None:
            yield Piece(name, skipped="Zstandard-compressed, which this Python can't read: unpack it first")
            return
        with inner:
            yield from _stream(_Capped(inner, budget), name, depth + 1, budget)
    elif kind == "zip":
        if depth >= MAX_DEPTH:
            yield Piece(name, skipped="compressed or archived too many layers deep")
            return
        data = fh.read(IN_MEMORY + 1)
        if len(data) > IN_MEMORY:
            yield Piece(name, skipped=f"a zip file inside another file, larger than {IN_MEMORY >> 20} MB: "
                                      "unpack it first")
            return
        yield from _zip(io.BytesIO(data), name, depth + 1, budget)
    elif kind == "tar":
        if depth >= MAX_DEPTH:
            yield Piece(name, skipped="compressed or archived too many layers deep")
            return
        yield from _tar(fh, name, depth + 1, budget)
    elif kind in ("7z", "rar"):
        yield Piece(name, skipped=f"{'7-Zip' if kind == '7z' else 'RAR'} archives aren't opened: unpack it first")
    elif kind == "parquet":
        yield Piece(name, unit="row", skipped="Parquet inside an archive or compressed file: unpack it first")
    elif kind == "text":
        yield Piece(name, blocks=blocks(fh, text=True))
    elif kind in _TEXT:
        yield Piece(name, blocks=blocks(_Decoded(fh, _codec(kind, head)), text=True))
    else:
        yield Piece(name, unit="string", blocks=blocks(fh, text=False), binary=True)


def _zip(fh, name: str, depth: int, budget: Budget) -> Iterator[Piece]:
    try:
        zf = zipfile.ZipFile(fh)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError):
        fh.seek(0)                          # damaged: whatever text is written in it
        yield Piece(name, unit="string", blocks=blocks(fh, text=False), binary=True)
        return
    with zf:
        names = set(zf.namelist())
        if SAFE_XML:
            office = _office(zf, names, name, depth, budget)
            if office is not None:
                yield from office
                return
        yield from _members(zf, zf.infolist(), name, depth, budget)


def _members(zf, infos, name: str, depth: int, budget: Budget) -> Iterator[Piece]:
    for info in infos:
        if info.is_dir():
            continue
        budget.files += 1
        if budget.files > MAX_MEMBERS:
            yield Piece(_label(name), skipped=f"only the first {MAX_MEMBERS:,} files inside were read")
            return
        inner = _label(f"{name}/{info.filename}")
        if info.flag_bits & 0x1:
            yield Piece(inner, skipped="password-protected: left closed")
            continue
        try:
            member = zf.open(info)
        except NotImplementedError:
            yield Piece(inner, skipped="compressed with a method this Python can't read: unpack it first")
            continue
        except (zipfile.BadZipFile, OSError, EOFError, ValueError, RuntimeError) as exc:
            yield Piece(inner, skipped=f"could not be read ({exc})")
            continue
        with member:
            yield from _stream(_Capped(member, budget), inner, depth, budget)


def _tar(fh, name: str, depth: int, budget: Budget) -> Iterator[Piece]:
    try:
        with tarfile.open(fileobj=fh, mode="r|") as tf:
            for member in tf:
                if not member.isfile():
                    continue
                budget.files += 1
                if budget.files > MAX_MEMBERS:
                    yield Piece(_label(name), skipped=f"only the first {MAX_MEMBERS:,} files inside were read")
                    return
                data = tf.extractfile(member)
                if data is not None:
                    yield from _stream(data, _label(f"{name}/{member.name}"), depth, budget)
    except tarfile.TarError as exc:
        yield Piece(_label(name), skipped=f"tar archive could not be read to the end ({exc})")


# -- Office and OpenDocument files ------------------------------------------------------------------

def _natural(name: str):
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", name)]


def _office(zf, names: set, name: str, depth: int, budget: Budget):
    """The pieces of an Office Open XML or OpenDocument file, or None when it is a plain zip."""
    def parts(pattern):
        return sorted((n for n in names if re.fullmatch(pattern, n)), key=_natural)

    embedded = [i for i in zf.infolist() if re.match(r"(?:xl|word|ppt)/embeddings/", i.filename)]
    if "[Content_Types].xml" in names:
        links = parts(r"(?:xl|word|ppt)/(?:.*/)?_rels/[^/]+\.rels")
        sheets = parts(r"xl/worksheets/[^/]+\.xml")
        if sheets:
            notes = parts(r"xl/(?:comments[^/]*|comments/[^/]+|threadedComments/[^/]+)\.xml")
            lines = _chain(_xlsx_rows(zf, sheets, budget), _xml_lines(zf, notes, {"comment", "threadedComment"}, budget),
                           _link_lines(zf, links, budget))
            return _with_embedded(Piece(name, unit="row", blocks=_line_blocks(lines)), zf, embedded, name, depth, budget)
        if "word/document.xml" in names:
            body = parts(r"word/(?:document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml")
            lines = _chain(_xml_lines(zf, body, {"p", "tr"}, budget), _link_lines(zf, links, budget))
            return _with_embedded(Piece(name, unit="paragraph", blocks=_line_blocks(lines)), zf, embedded, name, depth, budget)
        slides = parts(r"ppt/slides/slide\d+\.xml") + parts(r"ppt/notesSlides/notesSlide\d+\.xml")
        if slides:
            notes = parts(r"ppt/comments/[^/]+\.xml")
            lines = _chain(_xml_lines(zf, slides, {"p", "tr"}, budget), _xml_lines(zf, notes, {"cm"}, budget),
                           _link_lines(zf, links, budget))
            return _with_embedded(Piece(name, unit="paragraph", blocks=_line_blocks(lines)), zf, embedded, name, depth, budget)
        return None
    if "mimetype" in names and "content.xml" in names:
        kind = zf.read("mimetype")[:100]
        if not kind.startswith(b"application/vnd.oasis.opendocument"):
            return None
        with zf.open("content.xml") as fh:
            start = fh.read(64).lstrip()
        if not start.startswith(b"<"):
            return iter([Piece(name, skipped="password-protected: left closed")])
        if b"spreadsheet" in kind:
            return iter([Piece(name, unit="row", blocks=_line_blocks(
                _xml_lines(zf, ["content.xml"], {"table-row"}, budget)))])
        return iter([Piece(name, unit="paragraph", blocks=_line_blocks(
            _xml_lines(zf, ["content.xml"], {"p", "h", "table-row"}, budget)))])
    return None


def _with_embedded(piece: Piece, zf, embedded, name: str, depth: int, budget: Budget) -> Iterator[Piece]:
    yield piece
    yield from _members(zf, embedded, name, depth, budget)


def _chain(*iterables):
    for it in iterables:
        yield from it


def _local(tag) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


# What starts a run of text inside a line: a tab or a cell, a line break, a run of spaces.
_SEPARATORS = {"tab": "\t", "tc": "\t", "table-cell": "\t", "covered-table-cell": "\t", "br": " ", "cr": " ",
               "line-break": " ", "s": " ", "p": " "}


def _text(elem, skip=()) -> str:
    """The text in an element, in document order, with tabs and breaks kept as separators and
    link targets (``href`` attributes) included."""
    out: list[str] = []
    stack = [(elem, True)]
    while stack:
        e, entering = stack.pop()
        if not entering:
            if e is not elem and e.tail:
                out.append(e.tail)
            continue
        stack.append((e, False))
        local = _local(e.tag)
        if local in skip:
            continue
        sep = _SEPARATORS.get(local)
        if sep:
            out.append(sep)
        for key, value in e.attrib.items():
            if key.endswith("}href") or key == "href":
                out.append(f" {value} ")
        if e.text:
            out.append(e.text)
        stack.extend((child, True) for child in reversed(list(e)))
    return "".join(out)


def _elements(fh, tags: set):
    """Each element named in ``tags`` (by local name) once it has ended, unless it sits inside another
    one (a paragraph in a table row: the row is the line); then it is let go."""
    stack: list = []
    for event, elem in ET.iterparse(fh, events=("start", "end")):
        if event == "start":
            stack.append(elem)
            continue
        stack.pop()
        if _local(elem.tag) in tags and not any(_local(a.tag) in tags for a in stack):
            yield elem
            elem.clear()
            if stack:
                try:
                    stack[-1].remove(elem)
                except ValueError:
                    pass


def _xml_lines(zf, parts: list[str], tags: set, budget: Budget) -> Iterator[str]:
    for part in parts:
        with zf.open(part) as fh:
            for elem in _elements(_Capped(fh, budget), tags):
                yield _text(elem, skip=("rPh",))


def _xlsx_rows(zf, sheets: list[str], budget: Budget) -> Iterator[str]:
    """A tab-separated line per row. Shared strings that can't hold an address are kept as ""."""
    shared: list[str] = []
    if "xl/sharedStrings.xml" in zf.namelist():
        with zf.open("xl/sharedStrings.xml") as fh:
            for si in _elements(_Capped(fh, budget), {"si"}):
                text = _text(si, skip=("rPh",))
                shared.append(text if ("." in text or ":" in text) else "")
    for sheet in sheets:
        with zf.open(sheet) as fh:
            for row in _elements(_Capped(fh, budget), {"row"}):
                cells = []
                for c in row:
                    if _local(c.tag) != "c":
                        continue
                    value = formula = ""
                    for child in c:
                        local = _local(child.tag)
                        if local == "v":
                            value = child.text or ""
                        elif local == "is":
                            value = _text(child, skip=("rPh",))
                        elif local == "f":
                            formula = child.text or ""
                    if c.get("t") == "s":
                        try:
                            value = shared[int(value)]
                        except (ValueError, IndexError):
                            value = ""
                    cells.append(f"{value} {formula}" if formula else value)
                yield "\t".join(cells)


def _link_lines(zf, parts: list[str], budget: Budget) -> Iterator[str]:
    """The external targets (hyperlinks and the like) in a document's relationship parts."""
    for part in parts:
        with zf.open(part) as fh:
            for rel in _elements(_Capped(fh, budget), {"Relationship"}):
                if rel.get("TargetMode") == "External" and rel.get("Target"):
                    yield rel.get("Target")
