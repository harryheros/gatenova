/* Boot code for PCs and VMs that start the installation ISO in legacy BIOS
 * mode. GateNova boots with UEFI only; instead of a black screen this
 * prints how to switch, then halts. Loaded by El Torito ("no emulation")
 * at 0000:7C00 and run in 16-bit real mode.
 *
 *   as --32 -o bios-stub.o bios-stub.S
 *   ld -m elf_i386 -Ttext=0x7c00 --oformat=binary -o bios.img bios-stub.o
 */
	.code16
	.text
	.globl _start
_start:
	cli
	xorw	%ax, %ax
	movw	%ax, %ds
	movw	%ax, %es
	movw	%ax, %ss
	movw	$0x7c00, %sp
	sti
	movw	$0x0003, %ax		/* 80x25 text mode, clears the screen */
	int	$0x10
	/* COM1 at 115200 8N1, for machines with a serial console */
	movw	$0x3f9, %dx
	xorb	%al, %al
	outb	%al, %dx		/* no interrupts */
	movw	$0x3fb, %dx
	movb	$0x80, %al
	outb	%al, %dx		/* divisor latch */
	movw	$0x3f8, %dx
	movb	$1, %al
	outb	%al, %dx		/* 115200 baud */
	movw	$0x3f9, %dx
	xorb	%al, %al
	outb	%al, %dx
	movw	$0x3fb, %dx
	movb	$3, %al
	outb	%al, %dx		/* 8 bits, no parity, 1 stop bit */
	movw	$message, %si
1:	lodsb
	testb	%al, %al
	jz	2f
	movb	%al, %cl
	movb	$0x0e, %ah		/* teletype output to the screen */
	xorw	%bx, %bx
	int	$0x10
	movw	$0x3fd, %dx		/* and to the serial port */
3:	inb	%dx, %al
	testb	$0x20, %al
	jz	3b
	movw	$0x3f8, %dx
	movb	%cl, %al
	outb	%al, %dx
	jmp	1b
2:	cli
	hlt
	jmp	2b

message:
	.ascii	"\r\n  GateNova starts with UEFI only.\r\n\r\n"
	.ascii	"  This machine started the installation disc in legacy BIOS mode.\r\n\r\n"
	.ascii	"  Proxmox VE: Hardware > BIOS > OVMF (UEFI), then Add > EFI Disk\r\n"
	.ascii	"  (Pre-Enroll keys off), and start the VM again.\r\n\r\n"
	.ascii	"  Other machines: turn on UEFI boot (and turn off Secure Boot)\r\n"
	.ascii	"  in the firmware settings.\r\n\r\n"
	.asciz	"  You can turn this machine off now.\r\n"

	. = _start + 2048		/* the four sectors El Torito loads */
