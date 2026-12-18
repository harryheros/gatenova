#!/bin/sh
# Builds the installation ISO from the disk image: make iso VERSION=...
#
#   mkiso.sh VERSION OUTPUT_DIR ISO_FILE
#
# The ISO holds the system partition as a file (gatenova/root.erofs) and
# the files of the boot partition (gatenova/esp/), which "Install to
# disk" writes to the chosen disk. It boots with UEFI from an El Torito
# image that starts the same kernel with a live command line: the initrd
# mounts the disc and the system file as the root, and settings stay in
# memory. A legacy BIOS gets a short message instead (bios-stub.S).
# Needs sfdisk, mtools, mkfs.vfat, objcopy, blkid, as, ld and xorriso.
set -eu
v=$1 out=$2 iso=$3
here=$(cd "$(dirname "$0")" && pwd)
raw=$out/gatenova_$v.raw
uki=$out/gatenova_$v.efi
label=$(printf 'GATENOVA_%s' "$v" | tr -c 'A-Za-z0-9_\n' '_' | tr a-z A-Z | cut -c1-32)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/iso/gatenova/esp" "$work/iso/boot"

# The boot partition's files, exactly as in the disk image.
esp_off=$(sfdisk -J "$raw" | python3 -c 'import json,sys
for p in json.load(sys.stdin)["partitiontable"]["partitions"]:
    if p["type"].upper() == "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": print(p["start"] * 512); break')
mcopy -s -n -m -i "$raw@@$esp_off" '::*' "$work/iso/gatenova/esp/"
test -f "$work/iso/gatenova/esp/EFI/Linux/gatenova_$v.efi"
cp "$out/gatenova_$v.root.raw" "$work/iso/gatenova/root.erofs"

# Live command line: the image's own, with the root on the disc.
objcopy -O binary --only-section=.cmdline "$uki" "$work/cmdline"
live=$(tr -d '\0' < "$work/cmdline" | tr ' ' '\n' | grep -v -e '^root=' -e '^rootfstype=' -e '^$' | tr '\n' ' ')
# The initrd mounts the disc, then the system file on it (which attaches a
# loop device), and takes that device as the root by its filesystem UUID:
# systemd's root= names a device, not a file.
uuid=$(blkid -p -s UUID -o value "$out/gatenova_$v.root.raw")
test -n "$uuid"
live="${live}gatenova.live rd.systemd.mount-extra=LABEL=$label:/run/gn-media:iso9660:ro"
live="$live rd.systemd.mount-extra=/run/gn-media/gatenova/root.erofs:/run/gn-root:erofs:ro,loop"
live="$live root=UUID=$uuid rootfstype=erofs"

# El Torito UEFI image: systemd-boot with installer and live entries. The
# kernel is not under /EFI/Linux, where systemd-boot would also list it with
# the installed system's command line.
size=$(( ($(stat -c %s "$uki") / 1048576) + 8 ))
truncate -s "${size}M" "$work/iso/boot/efi.img"
mkfs.vfat -n GNBOOT "$work/iso/boot/efi.img" > /dev/null
img=$work/iso/boot/efi.img
mmd -i "$img" ::/EFI ::/EFI/BOOT ::/loader ::/loader/entries ::/gatenova
mcopy -i "$img" "$work/iso/gatenova/esp/EFI/BOOT/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$img" "$uki" ::/gatenova/live.efi
printf 'timeout 5\ndefault install.conf\nconsole-mode auto\neditor no\n' > "$work/loader.conf"
printf 'title Install GateNova %s\nefi /gatenova/live.efi\noptions %s gatenova.installer\n' "$v" "$live" > "$work/install.conf"
printf 'title GateNova %s (Live mode - try without installing)\nefi /gatenova/live.efi\noptions %s\n' "$v" "$live" > "$work/live.conf"
mcopy -i "$img" "$work/loader.conf" ::/loader/loader.conf
mcopy -i "$img" "$work/install.conf" ::/loader/entries/install.conf
mcopy -i "$img" "$work/live.conf" ::/loader/entries/live.conf

# Legacy BIOS: a message to use UEFI.
as --32 -o "$work/bios.o" "$here/bios-stub.S"
ld -m elf_i386 -Ttext=0x7c00 --oformat=binary -o "$work/iso/boot/bios.img" "$work/bios.o"

cat > "$work/iso/README.txt" <<TXT
GateNova $v installation disc

Start a computer or VM from this disc with UEFI (Secure Boot off). The boot
menu defaults to the guided GateNova installer, and also offers a Live mode
entry to try GateNova without installing.
See https://github.com/harryheros/gatenova/blob/main/docs/INSTALL.md
TXT

rm -f "$iso"
xorriso -as mkisofs -quiet -iso-level 3 -R -V "$label" -o "$iso" \
	-b boot/bios.img -no-emul-boot -boot-load-size 4 -c boot/boot.cat \
	-eltorito-alt-boot -e boot/efi.img -no-emul-boot \
	"$work/iso"
echo "$iso: $(du -h "$iso" | cut -f1), volume $label"
