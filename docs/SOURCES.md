# Source code of the disk image

The GateNova disk image combines three kinds of software:

- **GateNova itself**: the `novad` binary (with the web interface) and the
  files under `image/` in this repository, under the AGPL-3.0 (LICENSE).
  Its source is this repository at the release's tag.
- **DNSNova**: the `dnsnova` binary (`/usr/bin/dnsnova`, pinned to v2.5.0
  in `Makefile`), under the AGPL-3.0. Its source is
  https://github.com/harryheros/dnsnova at tag `v2.5.0`.
- **Unmodified Debian packages** from Debian 13 "trixie": the Linux kernel,
  systemd, nftables, dnsmasq, ppp, wireguard-tools, miniupnpd and their
  dependencies. Each keeps its own license, many of them GPL-2.0 or
  GPL-3.0. On an installed system, every package's copyright and license terms are in
  `/usr/share/doc/<package>/copyright`.

The image also contains firmware for network cards and processors from
Debian's `firmware-*` packages. That firmware is distributed under its
vendors' redistribution terms, without source code.

## Which packages

Each release includes `gatenova-<version>.manifest.json`, which lists
every package in its image with the exact version.

## Getting the source

The source of every version of every Debian package stays available from
the Debian snapshot archive:
`https://snapshot.debian.org/binary/<package>/` leads from a package name
in the manifest to its source package and versions. On a Debian system with
source repositories enabled, `apt-get source <package>=<version>` fetches
it as well.

In addition, for at least three years after each release, the maintainer
will give anyone the complete corresponding source code of the GPL- and
LGPL-licensed software in that release's image, as a download or on a
storage medium, for no more than the cost of providing it. Ask through
https://novaod.com/licensing or at licensing@novaod.com, naming the
release.

If you distribute the image yourself, for example on hardware you sell,
the licenses of the Debian packages apply to that distribution too. A commercial
license for GateNova (COMMERCIAL.md) does not change them.

This file, LICENSE and THIRD_PARTY_NOTICES.md are also in every image, in
`/usr/share/doc/gatenova/`.
