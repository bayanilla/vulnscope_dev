"""IOC addresses in any file: Unicode text, compressed files, archives, Office and OpenDocument
files, Parquet and the text written in binary files (anyfile.py, ioc_archive.sweep_files)."""
import bz2
import codecs
import gzip
import io
import lzma
import os
import random
import shutil
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

from vulnflow import anyfile, ioc_archive
from vulnflow.ioc_archive import Matcher, sweep_files

BAD, BAD6 = "203.0.113.66", "2001:db8::66"
ARCHIVE = {("ip", BAD): {"id": f"ip:{BAD}", "type": "ip", "value": BAD},
           ("ip", BAD6): {"id": f"ip:{BAD6}", "type": "ip", "value": BAD6}}
TEXT = ("10:00 host 10.0.0.13 to 198.51.100.1 port 80\n"
        f"10:01 host 10.0.0.12 to {BAD} port 443\n"
        "10:02 host 10.0.0.14 to 198.51.100.2 port 80\n")

# Minimal Office Open XML and OpenDocument parts, written the way ECMA-376 and ODF 1.4 lay them out
NS_S = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
NS_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
NS_P = ('xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"')
NS_R = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"'
NS_O = ('xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        'xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" '
        'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:xlink="http://www.w3.org/1999/xlink"')
TYPES = '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>'


def zip_bytes(parts: dict, compression=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        for name, data in parts.items():
            z.writestr(name, data)
    return buf.getvalue()


def sweep(paths, archive=ARCHIVE):
    m = Matcher(archive, set())
    read = sweep_files(m, paths, internal=lambda host: host.startswith("10."))
    return read, {row["value"]: row for row in m.matches()}


class AnyFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, data: bytes):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_recognised_by_first_bytes(self):
        self.assertEqual(anyfile.sniff(b"plain 1.2.3.4\n"), "text")
        self.assertEqual(anyfile.sniff(codecs.BOM_UTF16_LE + "a".encode("utf-16-le")), "utf-16-le")
        self.assertEqual(anyfile.sniff(TEXT.encode("utf-16-le")), "utf-16-le")      # no byte-order mark
        self.assertEqual(anyfile.sniff(TEXT.encode("utf-16-be")), "utf-16-be")
        self.assertEqual(anyfile.sniff(TEXT.encode("utf-32")), "utf-32")
        self.assertEqual(anyfile.sniff(gzip.compress(b"x")), "gzip")
        self.assertEqual(anyfile.sniff(bz2.compress(b"x")), "bzip2")
        self.assertEqual(anyfile.sniff(lzma.compress(b"x")), "xz")
        self.assertEqual(anyfile.sniff(zip_bytes({"a": "b"})), "zip")
        self.assertEqual(anyfile.sniff(b"PAR1\x00\x00"), "parquet")
        self.assertEqual(anyfile.sniff(b"MZ\x90\x00\x03\x00\x00\x00\x04\x00"), "binary")

    def test_unicode_text_any_byte_order(self):
        paths = [self.write("le_bom.txt", codecs.BOM_UTF16_LE + TEXT.encode("utf-16-le")),
                 self.write("le.txt", TEXT.encode("utf-16-le")),
                 self.write("be_bom.txt", codecs.BOM_UTF16_BE + TEXT.encode("utf-16-be")),
                 self.write("be.txt", TEXT.encode("utf-16-be")),
                 self.write("u32.txt", TEXT.encode("utf-32")),
                 self.write("le.txt.gz", gzip.compress(codecs.BOM_UTF16_LE + TEXT.encode("utf-16-le")))]
        read, got = sweep(paths)
        self.assertEqual(read, [{"file": os.path.basename(p), "lines": 3, "hits": 1} for p in paths])
        self.assertEqual(sum(got[BAD]["observed"].values()), 6)
        self.assertEqual(got[BAD]["hosts"], ["10.0.0.12"])

    def test_compressed_files_and_archives(self):
        inner = zip_bytes({"deep/notes.txt": f"deep mention {BAD} from 10.0.0.77\n"})
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w:gz") as t:
            data = TEXT.encode()
            info = tarfile.TarInfo("var/log/fw.log")
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
        paths = [self.write("fw.log.bz2", bz2.compress(TEXT.encode())),
                 self.write("fw.log.xz", lzma.compress(TEXT.encode())),
                 self.write("logs.tgz", tar.getvalue()),
                 self.write("bundle.zip", zip_bytes({"fw/traffic.log": TEXT, "nested.zip": inner,
                                                     "old.log.gz": gzip.compress(TEXT.encode()),
                                                     "v6.txt": f"peer [{BAD6.upper()}]:443\n",
                                                     "empty/": ""}))]
        read, got = sweep(paths)
        self.assertEqual([r["file"] for r in read],
                         ["fw.log.bz2", "fw.log.xz", "logs.tgz/var/log/fw.log", "bundle.zip/fw/traffic.log",
                          "bundle.zip/nested.zip/deep/notes.txt", "bundle.zip/old.log.gz", "bundle.zip/v6.txt"])
        self.assertTrue(all(r["hits"] == 1 for r in read), read)
        self.assertEqual(got[BAD]["observed"]["line(s) in bundle.zip/nested.zip/deep/notes.txt"], 1)
        self.assertEqual(got[BAD]["hosts"], ["10.0.0.12", "10.0.0.77"])
        self.assertEqual(got[BAD6]["observed"], {"line(s) in bundle.zip/v6.txt": 1})

    @unittest.skipUnless(anyfile.SAFE_XML, "Office files are parsed only with expat 2.6.0 or later")
    def test_office_and_opendocument_files(self):
        xlsx = zip_bytes({
            "[Content_Types].xml": TYPES,
            "xl/workbook.xml": f"<workbook {NS_S}/>",
            "xl/sharedStrings.xml": f"<sst {NS_S}><si><t>10.0.0.12</t></si><si><r><t>203.0.</t></r>"
                                    f"<r><rPr><b/></rPr><t>113.66</t></r><rPh><t>10.0.0.99</t></rPh></si></sst>",
            "xl/worksheets/sheet1.xml": f'<worksheet {NS_S}><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c>'
                                        '<c r="B1" t="s"><v>1</v></c><c r="C1"><v>443</v></c></row>'
                                        '<row r="2"><c r="A2" t="inlineStr"><is><t>ok 198.51.100.7</t></is></c></row>'
                                        "</sheetData></worksheet>",
            "xl/comments1.xml": f'<comments {NS_S}><commentList><comment ref="A2"><text><r><t>seen {BAD}</t></r>'
                                "</text></comment></commentList></comments>",
            "xl/worksheets/_rels/sheet1.xml.rels": f'<Relationships {NS_R}><Relationship Id="rId1" Type="hyperlink" '
                                                   f'Target="http://{BAD}/panel" TargetMode="External"/></Relationships>'})
        docx = zip_bytes({
            "[Content_Types].xml": TYPES,
            "word/document.xml": f"<w:document {NS_W}><w:body>"
                                 "<w:p><w:r><w:t>Beacon from 10.0.0.31 to 203.0.</w:t></w:r><w:r><w:rPr><w:b/></w:rPr>"
                                 "<w:t>113.66</w:t></w:r></w:p>"
                                 "<w:p><w:r><w:t>10.0.0.32</w:t></w:r><w:r><w:tab/></w:r><w:r><w:t>198.51.100.9</w:t></w:r></w:p>"
                                 "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>10.0.0.33</w:t></w:r></w:p></w:tc>"
                                 f"<w:tc><w:p><w:r><w:t>{BAD}</w:t></w:r></w:p></w:tc></w:tr></w:tbl></w:body></w:document>",
            "word/header1.xml": f"<w:hdr {NS_W}><w:p><w:r><w:t>Header {BAD}</w:t></w:r></w:p></w:hdr>"})
        pptx = zip_bytes({
            "[Content_Types].xml": TYPES,
            "ppt/slides/slide1.xml": f"<p:sld {NS_P}><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>C2 at {BAD}"
                                     "</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>",
            "ppt/notesSlides/notesSlide1.xml": f"<p:notes {NS_P}><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r>"
                                               f"<a:t>note {BAD}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"})
        ods = zip_bytes({
            "mimetype": "application/vnd.oasis.opendocument.spreadsheet",
            "content.xml": f"<office:document-content {NS_O}><office:body><office:spreadsheet><table:table>"
                           "<table:table-row><table:table-cell><text:p>10.0.0.40</text:p></table:table-cell>"
                           f"<table:table-cell><text:p>{BAD}</text:p></table:table-cell></table:table-row>"
                           "</table:table></office:spreadsheet></office:body></office:document-content>"})
        odt = zip_bytes({
            "mimetype": "application/vnd.oasis.opendocument.text",
            "content.xml": f"<office:document-content {NS_O}><office:body><office:text><text:p>see "
                           f'<text:a xlink:href="http://{BAD}/x">the panel</text:a></text:p>'
                           "<text:p>nothing</text:p></office:text></office:body></office:document-content>"})
        locked = zip_bytes({"mimetype": "application/vnd.oasis.opendocument.text", "content.xml": b"\x93\x11encrypted"})
        paths = [self.write(n, d) for n, d in (("book.xlsx", xlsx), ("report.docx", docx), ("deck.pptx", pptx),
                                               ("book.ods", ods), ("report.odt", odt), ("locked.odt", locked))]
        read, got = sweep(paths)
        self.assertEqual(read, [{"file": "book.xlsx", "unit": "row", "lines": 4, "hits": 3},
                                {"file": "report.docx", "unit": "paragraph", "lines": 4, "hits": 3},
                                {"file": "deck.pptx", "unit": "paragraph", "lines": 2, "hits": 2},
                                {"file": "book.ods", "unit": "row", "lines": 1, "hits": 1},
                                {"file": "report.odt", "unit": "paragraph", "lines": 2, "hits": 1},
                                {"file": "locked.odt", "skipped": "password-protected: left closed"}])
        self.assertEqual(got[BAD]["observed"], {"row(s) in book.xlsx": 3, "paragraph(s) in report.docx": 3,
                                                "paragraph(s) in deck.pptx": 2, "row(s) in book.ods": 1,
                                                "paragraph(s) in report.odt": 1})
        # the other addresses in the same spreadsheet row, paragraph or table row
        self.assertEqual(got[BAD]["hosts"], ["10.0.0.12", "10.0.0.31", "10.0.0.33", "10.0.0.40"])

    def test_parquet_rows(self):
        import duckdb
        path = os.path.join(self.tmp, "flows.parquet")
        duckdb.sql(f"COPY (SELECT '10.0.0.12' AS src, '{BAD}' AS dst, 443 AS port UNION ALL "
                   f"SELECT '10.0.0.13', '198.51.100.1', 80) TO '{path}' (FORMAT parquet)")
        read, got = sweep([path])
        self.assertEqual(read, [{"file": "flows.parquet", "unit": "row", "lines": 2, "hits": 1}])
        self.assertEqual(got[BAD]["hosts"], ["10.0.0.12"])

    def test_text_written_in_binary_files(self):
        rnd = random.Random(5)
        noise = bytes(rnd.choice(range(128, 256)) for _ in range(3000))
        blob = (noise + f"\x00cfg=C2 {BAD}:8443\x00".encode() + noise
                + f"Server {BAD} user 10.1.1.1".encode("utf-16-le") + noise
                + f"v6 {BAD6}".encode("utf-16-le") + noise)
        read, got = sweep([self.write("sample.exe", blob)])
        self.assertEqual(read, [{"file": "sample.exe", "unit": "string", "bytes": len(blob), "hits": 3}])
        self.assertEqual(got[BAD]["observed"], {"string(s) in sample.exe": 2})
        self.assertEqual(got[BAD]["hosts"], ["10.1.1.1"])
        self.assertEqual(got[BAD6]["observed"], {"string(s) in sample.exe": 1})

    def test_leading_zeros_count_as_the_same_address(self):
        line = "blocked 203.000.113.066 from 10.0.0.9\n"
        read, got = sweep([self.write("edge.log", line.encode()),
                           self.write("edge.zip", zip_bytes({"edge.log": line}))])
        self.assertEqual([r["hits"] for r in read], [1, 1])
        self.assertEqual(got[BAD]["hosts"], ["10.0.0.9"])

    def test_read_here_when_duckdb_cannot(self):
        path = self.write("fw.log", TEXT.encode())
        with mock.patch.object(ioc_archive, "_duck_sweep", side_effect=RuntimeError("no")):
            read, got = sweep([path])
        self.assertEqual(read, [{"file": "fw.log", "lines": 3, "hits": 1}])

    def test_blocks_never_split_an_address(self):
        text = (f"x{BAD} y,{BAD};" * 300).encode()          # one long line
        with mock.patch.object(anyfile, "BLOCK", 37):
            parts = list(anyfile.blocks(io.BytesIO(text), text=True))
        self.assertGreater(len(parts), 10)
        self.assertEqual(b"".join(parts), text)
        self.assertEqual(sum(p.count(BAD.encode()) for p in parts), 600)    # none cut in two

    def test_limits(self):
        nested = b"deep 203.0.113.66\n"
        name = "x.txt"
        for i in range(6):
            nested, name = zip_bytes({name: nested}), f"level{i}.zip"
        locked = bytearray(zip_bytes({"secret.txt": BAD, "open.txt": f"open {BAD}"}, zipfile.ZIP_STORED))
        locked[locked.find(b"PK\x03\x04") + 6] |= 1           # the encrypted flag, as a password zip sets it
        locked[locked.find(b"PK\x01\x02") + 8] |= 1
        paths = [self.write("nested.zip", nested), self.write("locked.zip", bytes(locked)),
                 self.write("big.zip", zip_bytes({"big.log": TEXT * 200})),
                 self.write("other.7z", b"7z\xbc\xaf\x27\x1c" + bytes(50))]
        with mock.patch.dict(os.environ, {"VULNSCOPE_MAX_GZ_BYTES": "5000"}):
            read, _ = sweep(paths)
        with mock.patch.object(anyfile, "MAX_MEMBERS", 3):
            read += sweep([self.write("many.zip", zip_bytes({f"f{i}.txt": f"n{i} {BAD}\n" for i in range(5)}))])[0]
        why = {r["file"]: r.get("skipped", "") for r in read}
        self.assertEqual(why["nested.zip/level4.zip/level3.zip/level2.zip/level1.zip"],
                         "compressed or archived too many layers deep")
        self.assertEqual(why["locked.zip/secret.txt"], "password-protected: left closed")
        self.assertEqual(why["locked.zip/open.txt"], "")
        self.assertEqual([f for f in why if f.startswith("many.zip/")], ["many.zip/f0.txt", "many.zip/f1.txt", "many.zip/f2.txt"])
        self.assertEqual(why["many.zip"], "only the first 3 files inside were read")
        self.assertTrue(why["big.zip"].startswith("stopped early: it expands to more than 5,000 bytes"))
        self.assertEqual(why["other.7z"], "7-Zip archives aren't opened: unpack it first")


if __name__ == "__main__":
    unittest.main()
