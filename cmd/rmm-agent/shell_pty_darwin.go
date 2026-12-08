//go:build darwin

package main

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

// Darwin ioctl constants (not all exported by x/sys/unix on every version).
const (
	tiocSPTLCK   = 0x80047441 // TIOCSPTLCK: set/unset lock
	tiocPTYGNAME = 0x40807453 // TIOCPTYGNAME: get slave device path
	tiocSWINSZ   = 0x80087467 // TIOCSWINSZ: set window size
)

// pty is a pseudo-terminal pair (macOS: TIOCPTYGNAME returns the slave path).
type pty struct {
	master *os.File
	slave  *os.File
}

func openPTY() (*pty, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	fd := int(m.Fd())
	var unlock int32
	if err := ioctl(fd, tiocSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil {
		m.Close()
		return nil, err
	}
	// macOS: TIOCPTYGNAME fills a 128-byte buffer with the slave path.
	var buf [128]byte
	if err := ioctl(fd, tiocPTYGNAME, uintptr(unsafe.Pointer(&buf[0]))); err != nil {
		m.Close()
		return nil, err
	}
	name := cstr(buf[:])
	s, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, err
	}
	return &pty{master: m, slave: s}, nil
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func ioctl(fd int, req uintptr, arg uintptr) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, arg)
	if errno != 0 {
		return errno
	}
	return nil
}

func (p *pty) Resize(rows, cols int) error {
	ws := struct {
		Row, Col, Xpixel, Ypixel uint16
	}{uint16(rows), uint16(cols), 0, 0}
	return ioctl(int(p.master.Fd()), tiocSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

func (p *pty) start(shell string) (*exec.Cmd, error) {
	if shell == "" {
		shell = os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/sh"
		}
	}
	c := exec.Command(shell, "-i")
	c.Stdin, c.Stdout, c.Stderr = p.slave, p.slave, p.slave
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := c.Start(); err != nil {
		return nil, err
	}
	_ = p.slave.Close()
	return c, nil
}

func (p *pty) Read(b []byte) (int, error)  { return p.master.Read(b) }
func (p *pty) Write(b []byte) (int, error) { return p.master.Write(b) }

var ptyOnce sync.Once

func (p *pty) Close() error {
	ptyOnce.Do(func() {})
	if p.master != nil {
		_ = p.master.Close()
	}
	return nil
}
