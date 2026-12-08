//go:build windows

package main

import (
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// Windows has no POSIX PTY without ConPTY plumbing; this is a functional
// pipe-based shell (line-buffered). Good enough for an RMM command shell;
// a ConPTY backend can replace it later without changing the wire contract.
type pty struct {
	stdin  io.WriteCloser
	stdout io.ReadCloser
	cmd    *exec.Cmd
	wmu    sync.Mutex
}

func openPTY() (*pty, error) {
	return &pty{}, nil // filled in start()
}

func (p *pty) Resize(rows, cols int) error { return nil } // no window to size

func (p *pty) start(shell string) (*exec.Cmd, error) {
	if shell == "" {
		shell = "cmd.exe"
	}
	var c *exec.Cmd
	if strings.HasSuffix(strings.ToLower(shell), "powershell.exe") {
		c = exec.Command(shell, "-NoLogo", "-NoProfile", "-Command", "-")
	} else {
		c = exec.Command(shell)
	}
	c.Env = os.Environ()
	in, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	c.Stderr = c.Stdout // merge
	if err := c.Start(); err != nil {
		return nil, err
	}
	p.stdin, p.stdout, p.cmd = in, out, c
	return c, nil
}

func (p *pty) Read(b []byte) (int, error) { return p.stdout.Read(b) }

func (p *pty) Write(b []byte) (int, error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	return p.stdin.Write(b)
}

func (p *pty) Close() error {
	if p.stdin != nil {
		_ = p.stdin.Close()
	}
	if p.stdout != nil {
		_ = p.stdout.Close()
	}
	return nil
}
