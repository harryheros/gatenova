package sshd

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// pty is a pseudo-terminal: the service holds master, the console menu
// runs on tty.
type pty struct{ master, tty *os.File }

func ioctl(fd, req, arg uintptr) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg); e != 0 {
		return e
	}
	return nil
}

func ioctlFile(f *os.File, req, arg uintptr) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ierr error
	if err := rc.Control(func(fd uintptr) {
		ierr = ioctl(fd, req, arg)
	}); err != nil {
		return err
	}
	return ierr
}

func openPTY() (*pty, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var unlock int32
	var n uint32
	if err := ioctlFile(m, syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil {
		m.Close()
		return nil, err
	}
	if err := ioctlFile(m, syscall.TIOCGPTN, uintptr(unsafe.Pointer(&n))); err != nil {
		m.Close()
		return nil, err
	}
	t, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		m.Close()
		return nil, err
	}
	return &pty{master: m, tty: t}, nil
}

func (p *pty) resize(rows, cols uint32) {
	if rows == 0 || cols == 0 || rows > 1000 || cols > 1000 {
		return
	}
	ws := struct{ Row, Col, X, Y uint16 }{uint16(rows), uint16(cols), 0, 0}
	_ = ioctlFile(p.master, syscall.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

func (p *pty) Close() {
	if p.tty != nil {
		p.tty.Close()
	}
	p.master.Close()
}
