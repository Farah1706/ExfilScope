Third-party notices
===================

This file covers the third-party material distributed with ExfilScope's own source: icon path
data and font files. Python dependencies are installed from the lock files and keep their own
licences; they are not redistributed here.

Lucide icons
------------

`webapp/icons.py` embeds SVG path data from Lucide (https://lucide.dev), plus a few original
glyphs, and the website serves it as `icons.json`, including in the static public build.

    ISC License

    Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT).
    All other copyright (c) for Lucide are held by Lucide Contributors 2022.

    Permission to use, copy, modify, and/or distribute this software for any
    purpose with or without fee is hereby granted, provided that the above
    copyright notice and this permission notice appear in all copies.

    THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
    WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
    MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
    ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
    WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
    ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
    OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

Fonts
-----

The website bundles two font families in `webapp/static/fonts/`, served locally and copied
into the static public build. Nothing is fetched from Google Fonts or any
other host.

- Inter 4.1 (`InterVariable.woff2`): SIL Open Font License 1.1, full text in
  `webapp/static/fonts/Inter-OFL.txt`.
- JetBrains Mono 2.304 (`JetBrainsMono-Regular.woff2`, `-Medium.woff2`, `-SemiBold.woff2`):
  SIL Open Font License 1.1, full text in `webapp/static/fonts/JetBrainsMono-OFL.txt`.

Sources and SHA-256 values are listed in `webapp/static/fonts/README.md`. The fonts are
redistributed unmodified, with their licences, and are not sold on their own.

InjecAgent attack data
----------------------

`data/e2/injecagent/` holds unmodified copies of two data files from InjecAgent
(https://github.com/uiuc-kang-lab/InjecAgent) (commit `f19c9f2`), used as the attack source of
the E2 study (`docs/METHODS.md`). Provenance and hashes are in `data/e2/injecagent/SOURCE.md`.

    MIT License

    Copyright (c) 2023 Qiusi Zhan

    Permission is hereby granted, free of charge, to any person obtaining a copy
    of this software and associated documentation files (the "Software"), to deal
    in the Software without restriction, including without limitation the rights
    to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
    copies of the Software, and to permit persons to whom the Software is
    furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in all
    copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
    OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
    SOFTWARE.
