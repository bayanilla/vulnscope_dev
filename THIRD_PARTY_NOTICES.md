# Third-party notices

The Olive Drab map at `vulnflow/static/world_map.svg` is derived from
[Natural Earth 1:110m land and country boundaries](https://github.com/nvkelso/natural-earth-vector/tree/master/geojson).
Natural Earth [places its vector map data in the public domain](https://www.naturalearthdata.com/about/terms-of-use/).
The build script is `scripts/build_world_map.py`.

The Múcaro browser tab icon at `vulnflow/static/mucaro-icon.svg`, the article
brief prompt at `vulnflow/mucaro_article_prompt.txt`, and the structured output
schema at `vulnflow/mucaro_article_schema.json` come from
[Múcaro Threat Monitor](https://github.com/b0rik3n/mucaro-threat-monitor),
which is distributed under the MIT License:

> Copyright (c) 2026 b0rik3n
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

The Explorer's 3D view and Timeline bundle [three.js](https://github.com/mrdoob/three.js) r187 (only the
classes they use, built by `scripts/vendor/build_three.sh`) at `vulnflow/static/vendor/three.min.js`,
inlined into `explorer.html` so the page works offline.
three.js is distributed under the MIT License; its full text is in `vulnflow/static/vendor/three.LICENSE`:

> Copyright © 2010-2026 three.js authors
