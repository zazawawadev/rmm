//go:build linux || freebsd

package main

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// pty is a pseudo-terminal pair: we read/write the master, the child owns the
// slave as its controlling terminal.
type pty struct {
	master *os.File
	slave  *os.File
}

// openPTY allocates a master/slave PTY without pulling in an external package
// (creack/pty is not available offline; /dev/ptmx + grantpt/unlockpt is the
// portable path on Linux/BSD/macOS).
func openPTY() (*pty, error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	fd := int(m.Fd())

	// unlockpt: ioctl(TIOCSPTLCK, &0)
	var unlock int32
	if err := ioctl(fd, unix.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil {
		m.Close()
		return nil, fmt.Errorf("unlockpt: %w", err)
	}
	// ptsname: ioctl(TIOCGPTN, &n)
	var n uint32
	if err := ioctl(fd, unix.TIOCGPTN, uintptr(unsafe.Pointer(&n))); err != nil {
		m.Close()
		return nil, fmt.Errorf("ptsname: %w", err)
	}
	name := fmt.Sprintf("/dev/pts/%d", n)
	if _, statErr := os.Stat(name); statErr != nil {
		// macOS names them /dev/ttysNNN; TIOCPTYGNAME is the macOS ioctl.
		name = ""
	}
	if name == "" {
		m.Close()
		return nil, fmt.Errorf("could not resolve pts name")
	}
	s, err := os.OpenFile(name, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, err
	}
	return &pty{master: m, slave: s}, nil
}

func ioctl(fd int, req uintptr, arg uintptr) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, arg)
	if errno != 0 {
		return errno
	}
	return nil
}

// Resize sets the window size on the master fd (TIOCSWINSZ).
func (p *pty) Resize(rows, cols int) error {
	ws := struct {
		Row, Col, Xpixel, Ypixel uint16
	}{uint16(rows), uint16(cols), 0, 0}
	return ioctl(int(p.master.Fd()), unix.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

// start attaches the slave as the child's stdio and controlling tty.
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
	// Setctty needs the ctty to be fd 0 in the child; Go dup's Stdin to 0.
	if err := c.Start(); err != nil {
		return nil, err
	}
	// The parent must close its slave handle so EOF on master works when the
	// child exits.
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
