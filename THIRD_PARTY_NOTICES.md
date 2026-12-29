# Third-party notices

GateNova is licensed under the GNU Affero General Public License v3.0 (see
LICENSE). The `novad` binary also contains the software below, under its
own licenses, whose notices follow. All of them are permissive licenses:
none places conditions on GateNova's own license, so GateNova can also be
licensed commercially (see COMMERCIAL.md).

| Component | Version | License | Where |
|---|---|---|---|
| Go standard library | the Go release novad is built with | BSD-3-Clause | compiled into novad |
| golang.org/x/crypto | 0.61.0 | BSD-3-Clause | SSH, compiled into novad |
| golang.org/x/sys | 0.51.0 | BSD-3-Clause | used by golang.org/x/crypto |
| Svelte | 5.60.2 | MIT | web interface, in novad |
| qrcode-generator | 2.0.4 | MIT | web interface, in novad |
| oui-data | 2.1.84 | BSD-2-Clause | list of network card makers, compiled into novad |

The disk image also includes the `dnsnova` binary (DNSNova 2.5.0,
https://github.com/harryheros/dnsnova) at `/usr/bin/dnsnova`, licensed
under the GNU Affero General Public License v3.0 (see "DNSNova" below
and docs/SOURCES.md), as well as Debian packages, which keep their own
licenses (many of them GPL): see docs/SOURCES.md for the list and their
source code.

Two kinds of data are not part of GateNova or of novad, and are not under
a permissive license. The disk image carries IPNova's country lists, used
by country blocking and, when turned on, by the countries in the firewall
log. The DNS filter downloads ShieldNova's lists when one
of its built-in lists is on. See "IPNova country lists" and "ShieldNova
DNS lists" below.

| Data | Version | License | Where |
|---|---|---|---|
| IPNova country lists | the week the image was built | CC BY-NC-SA 4.0 | /usr/share/gatenova/countries.txt.gz |
| ShieldNova DNS lists | downloaded daily | CC BY-NC-SA 4.0 | /var/lib/gatenova/dns-lists.json, only when used |

When a dependency is added or updated, update this file (tests check
that every Go module and every package the web interface depends on is
listed).

## Go standard library, golang.org/x/crypto and golang.org/x/sys

The three share this license text.

```
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Svelte

```
Copyright (c) 2016-2026 Svelte Contributors (https://github.com/sveltejs/svelte/graphs/contributors)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## qrcode-generator

```
Copyright (c) 2009 Kazuhiko Arase

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## oui-data

A copy of the public IEEE registry of MAC address prefixes, in which IEEE
asserts no copyright.

```
Copyright (c) silverwind
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## DNSNova

DNSNova 2.5.0, Copyright (c) 2026 Harry (https://github.com/harryheros/dnsnova),
licensed under the GNU Affero General Public License v3.0 (same license
text as GateNova's LICENSE).

The GateNova disk image ships the pinned `dnsnova` binary at
`/usr/bin/dnsnova` as GateNova's built-in DNS resolver (`gatenova-dnsnova.service`).
Its source code is at https://github.com/harryheros/dnsnova at tag `v2.5.0`,
and its own third-party notices live in that repository. Commercial
licensing for DNSNova is available under the same terms at
https://novaod.com/licensing or licensing@novaod.com.

## IPNova country lists

IPNova, Copyright (c) 2026 Harry (https://github.com/harryheros/ipnova),
licensed under the Creative Commons Attribution-NonCommercial-ShareAlike
4.0 International License: https://creativecommons.org/licenses/by-nc-sa/4.0/

The lists show the country an address block is registered in, taken from
the delegation files of APNIC, ARIN, RIPE NCC, LACNIC and AFRINIC and
nothing else (IPNova's global dataset, 4.3.0 and later; GateNova refuses
older lists). They include IPNova's RFC 5737 canaries, which never route.
GateNova takes them only with IPNova's signature (SHA256SUMS.sig).

Changes: GateNova puts the lists of all countries into one gzip file
(internal/countries) and leaves the blocks themselves as IPNova publishes
them. That file is shared under the same license.

Non-commercial use, such as in a home, is allowed under that license.
Commercial use, including use inside a company, needs IPNova's written
permission: https://novaod.com/licensing or licensing@novaod.com.

## ShieldNova DNS lists

ShieldNova, Copyright (c) 2026 Harry (https://github.com/harryheros/shieldnova),
licensed under the Creative Commons Attribution-NonCommercial-ShareAlike
4.0 International License: https://creativecommons.org/licenses/by-nc-sa/4.0/

The DNS filter's built-in lists are ShieldNova's: "Malware & phishing" is
shieldnova-security.txt; "Ads & trackers" is shieldnova-ads.txt and
shieldnova-privacy.txt. GateNova downloads them from jsDelivr or GitHub,
keeps the domains of each list's last good copy so that a failed download
does not lift its blocks, and does not ship them in the disk image.

Non-commercial use, such as in a home, is allowed under that license.
Commercial use, including use inside a company, needs ShieldNova's written
permission: https://novaod.com/licensing or licensing@novaod.com. The
security list includes domains from abuse.ch URLhaus and ThreatFox, whose
own terms apply to commercial use; ShieldNova's COMMERCIAL_LICENSE.md
explains.
