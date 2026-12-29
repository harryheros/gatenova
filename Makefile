# GateNova build. Needs Go 1.27+ (see go.mod) and Node 20.19+ / 22+; `make image` also needs mkosi
# (v25+) and root, `make vm-images` needs qemu-img, `make release-assets`
# needs xz.
VERSION         ?= 2.0.0
DNSNOVA_VERSION ?= 2.5.0
DNSNOVA_SHA256  ?= 3892f9b412198fce27ac8575ffd9f7d78d4422d2f303169883600cfd669954c4
DNSNOVA_URL     ?= https://github.com/harryheros/dnsnova/releases/download/v$(DNSNOVA_VERSION)/dnsnova-linux-amd64.tar.gz
GN_UPDATE_URL   ?= https://github.com/harryheros/gatenova/releases/latest/download/
MKOSI         ?= mkosi
# Public key that updates must be signed with (gpg --export), and for
# make release-assets the key to sign SHA256SUMS with (gpg --local-user).
GN_UPDATE_KEY ?= image/gatenova-release.gpg
GN_SIGN_KEY   ?=
MKOSI_FLAGS   ?=
OUT           := image/mkosi.output
GOFLAGS_REL   := -trimpath -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: all web novad dnsnova check test demo dev oui countries image vm-images iso release-assets clean

all: novad

web/node_modules: web/package-lock.json
	cd web && npm ci --no-audit --no-fund
	@touch $@

web: web/node_modules
	cd web && npm run build

novad: web
	CGO_ENABLED=0 go build $(GOFLAGS_REL) -o build/novad ./cmd/novad

# Everything that must pass before a push.
check: web/node_modules
	cd web && npm run check && npm test && npm run build
	go vet ./...
	go test ./...
	CGO_ENABLED=0 go build -o /dev/null ./cmd/novad

test:
	go test ./...

# Static UI with a simulated router, for previews.
demo: web/node_modules
	cd web && npm run build:demo

# Dry-run agent + UI on http://127.0.0.1:8080 (no system changes).
dev: novad
	./build/novad dev

# Brings the list of network card makers (internal/oui/vendors.txt) up to
# date with the IEEE registry, as republished daily in the npm package
# oui-data. Put the new version in THIRD_PARTY_NOTICES.md too.
oui:
	rm -rf build/oui && mkdir -p build/oui
	cd build/oui && npm pack --silent oui-data && tar -xzf oui-data-*.tgz
	go run ./internal/oui/update build/oui/package/index.json \
		"$$(node -p "require('./build/oui/package/package.json').version")" internal/oui/vendors.txt

# The country lists for country blocking: IPNova's data branch (only the
# lists, meta.json, SHA256SUMS and IPNova's signature of it), checked against
# all three and packed into one file for the image. The data is IPNova's, under CC BY-NC-SA 4.0 (see
# THIRD_PARTY_NOTICES.md), so it goes into the image, never this repository.
IPNOVA_REPO ?= https://github.com/harryheros/ipnova
countries: build/countries.txt.gz
build/countries.txt.gz:
	rm -rf build/ipnova
	git clone --quiet --depth 1 --branch data --filter=blob:none --no-checkout $(IPNOVA_REPO) build/ipnova
	cd build/ipnova && git sparse-checkout set --no-cone /SHA256SUMS /SHA256SUMS.sig /meta.json /country/ && git checkout --quiet data
	go run ./internal/countries/build build/ipnova $@

# Pinned DNSNova binary for the router image, verified against DNSNOVA_SHA256
# on every build (keeping the downloaded tarball cached while always re-verifying
# its checksum and extracting the executable from the verified archive). Only the
# dnsnova executable is extracted; upstream service files and configs are ignored.
DNSNOVA_TARBALL := build/dnsnova-$(DNSNOVA_VERSION)-linux-amd64.tar.gz
.PHONY: dnsnova
dnsnova:
	mkdir -p build
	@if [ ! -f "$(DNSNOVA_TARBALL)" ]; then \
		curl -fsSL --retry 3 -o "$(DNSNOVA_TARBALL).tmp" "$(DNSNOVA_URL)" && \
		mv "$(DNSNOVA_TARBALL).tmp" "$(DNSNOVA_TARBALL)"; \
	fi
	@if command -v sha256sum >/dev/null 2>&1; then \
		echo "$(DNSNOVA_SHA256)  $(DNSNOVA_TARBALL)" | sha256sum -c -; \
	else \
		echo "$(DNSNOVA_SHA256)  $(DNSNOVA_TARBALL)" | shasum -a 256 -c -; \
	fi
	tar -xzOf "$(DNSNOVA_TARBALL)" "dnsnova-v$(DNSNOVA_VERSION)-linux-amd64/dnsnova" > build/dnsnova.tmp || { rm -f build/dnsnova.tmp; exit 1; }
	chmod 0755 build/dnsnova.tmp
	mv build/dnsnova.tmp build/dnsnova
build/dnsnova: dnsnova

# The binary and the update URL go in through a generated extra tree, so the
# source tree is never modified.
image: novad dnsnova build/countries.txt.gz
	rm -rf build/image-extra
	install -D -m 0755 build/novad build/image-extra/usr/bin/novad
	install -D -m 0755 build/dnsnova build/image-extra/usr/bin/dnsnova
	install -D -m 0644 -t build/image-extra/usr/share/doc/gatenova LICENSE THIRD_PARTY_NOTICES.md docs/SOURCES.md
	install -D -m 0644 build/countries.txt.gz build/image-extra/usr/share/gatenova/countries.txt.gz
	@if [ -f "$(GN_UPDATE_KEY)" ]; then \
		install -D -m 0644 "$(GN_UPDATE_KEY)" build/image-extra/etc/systemd/import-pubring.gpg; \
	else \
		echo "warning: no $(GN_UPDATE_KEY): this image will refuse every update (set GN_UPDATE_KEY)" >&2; \
	fi
	mkdir -p build/image-extra/usr/lib/sysupdate.d $(OUT)
	for f in image/sysupdate.d/*.transfer; do \
		sed 's|@GN_UPDATE_URL@|$(GN_UPDATE_URL)|' $$f > build/image-extra/usr/lib/sysupdate.d/$$(basename $$f); \
	done
	cd image && $(MKOSI) $(MKOSI_FLAGS) --extra-tree=../build/image-extra -f --image-version=$(VERSION) build

# Disk images for hypervisors, converted from the raw image grown to 8 GiB:
# the settings partition is made from the free space on first boot.
vm-images:
	cp --sparse=always $(OUT)/gatenova_$(VERSION).raw $(OUT)/vm.raw
	truncate -s 8G $(OUT)/vm.raw
	cd $(OUT) && \
	qemu-img convert -O qcow2 -c vm.raw gatenova-$(VERSION).qcow2 && \
	qemu-img convert -O vmdk -o subformat=streamOptimized vm.raw gatenova-$(VERSION).vmdk && \
	qemu-img convert -O vhdx -o subformat=dynamic vm.raw gatenova-$(VERSION).vhdx
	rm -f $(OUT)/vm.raw

# Installation ISO: boots with UEFI into the guided GateNova installer (with
# a Live mode option); a legacy BIOS shows how to switch to UEFI. Needs
# xorriso, mtools, dosfstools, fdisk and binutils.
iso:
	./image/iso/mkiso.sh $(VERSION) $(OUT) $(OUT)/gatenova-$(VERSION).iso

# What a GitHub release carries: the disk image for new installs (and the
# hypervisor images and the ISO, after make vm-images iso), the files systemd-sysupdate
# fetches (see image/sysupdate.d), the same two as one file to upload, the
# package list, and SHA256SUMS.
# Release files are named gatenova-<version>.*; inside the system the boot
# entry and the partition labels keep mkosi's gatenova_<version>.
release-assets:
	rm -rf build/release && mkdir -p build/release
	xz -T0 -6 -c $(OUT)/gatenova_$(VERSION).raw > build/release/gatenova-$(VERSION).img.xz
	# xz: systemd-pull does not unpack zstd
	xz -T0 -6 -c $(OUT)/gatenova_$(VERSION).root.raw > build/release/gatenova-$(VERSION).root.raw.xz
	cp $(OUT)/gatenova_$(VERSION).efi build/release/gatenova-$(VERSION).efi
	cp $(OUT)/gatenova_$(VERSION).manifest build/release/gatenova-$(VERSION).manifest.json
	for f in qcow2 vmdk vhdx iso; do \
		[ ! -e $(OUT)/gatenova-$(VERSION).$$f ] || cp $(OUT)/gatenova-$(VERSION).$$f build/release/; \
	done
	# gatenova-<version>.update: the two files an update writes, with their
	# own signed checksums, for routers that cannot reach the release page
	# (System › Update › upload). A plain tar: its contents are compressed.
	@if [ -n "$(GN_SIGN_KEY)" ]; then \
		rm -rf build/update && mkdir -p build/update && \
		cp build/release/gatenova-$(VERSION).root.raw.xz build/release/gatenova-$(VERSION).efi build/update/ && \
		(cd build/update && sha256sum gatenova-$(VERSION).root.raw.xz gatenova-$(VERSION).efi > SHA256SUMS) && \
		gpg --batch --yes --local-user "$(GN_SIGN_KEY)" --detach-sign -o build/update/SHA256SUMS.gpg build/update/SHA256SUMS && \
		tar -C build/update --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf build/release/gatenova-$(VERSION).update \
			gatenova-$(VERSION).root.raw.xz gatenova-$(VERSION).efi SHA256SUMS SHA256SUMS.gpg && \
		rm -rf build/update; \
	else \
		echo "warning: no gatenova-$(VERSION).update without a signing key (set GN_SIGN_KEY)" >&2; \
	fi
	cd build/release && sha256sum gatenova-$(VERSION).* > SHA256SUMS
	@if [ -n "$(GN_SIGN_KEY)" ]; then \
		gpg --batch --yes --local-user "$(GN_SIGN_KEY)" --detach-sign -o build/release/SHA256SUMS.gpg build/release/SHA256SUMS; \
	else \
		echo "warning: SHA256SUMS not signed (set GN_SIGN_KEY); routers refuse unsigned updates" >&2; \
	fi

clean:
	rm -rf build web/dist-demo internal/gen/testdata/out
	find web/dist -mindepth 1 ! -name '.gitkeep' -delete 2>/dev/null || true
