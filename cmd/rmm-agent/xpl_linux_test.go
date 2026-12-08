//go:build linux

package main

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// SOCKS5 server tests. A minimal in-test echo server + a hand-written SOCKS5
// client prove the RFC 1928 handshake and CONNECT relay actually work.
// ---------------------------------------------------------------------------

// startEchoListener returns a TCP listener that echoes everything back.
func startEchoListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// startSocks5 spins up a real SOCKS5 pivot listener and returns its address.
func startSocks5(t *testing.T) string {
	t.Helper()
	pl := startTestPivot(t, "socks5", "")
	go serveSOCKS5(pl)
	return pl.addr
}

// startTestPivot creates a pivotListener bound to an ephemeral port and
// registers it so pivotTask-level bookkeeping stays consistent.
func startTestPivot(t *testing.T, mode, target string) *pivotListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pivot listen: %v", err)
	}
	pl := &pivotListener{ln: ln, addr: ln.Addr().String(), target: target,
		mode: mode, stop: make(chan struct{})}
	t.Cleanup(pl.shutdown)
	return pl
}

// socks5Connect performs the no-auth handshake and CONNECT to dest.
func socks5Connect(t *testing.T, proxyAddr, destHost string, destPort int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	// Greeting: version 5, one method (no-auth).
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatalf("read method reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("bad method reply: %v", reply)
	}
	// CONNECT with a domain-name ATYP.
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(destHost))}
	req = append(req, destHost...)
	req = append(req, byte(destPort>>8), byte(destPort&0xff))
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write connect: %v", err)
	}
	buf := make([]byte, 10)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		t.Fatalf("connect failed: rep=%d", buf[1])
	}
	return c
}

func TestSOCKS5Relay(t *testing.T) {
	echo := startEchoListener(t)
	ep := echo.Addr().(*net.TCPAddr)

	proxy := startSocks5(t)
	c := socks5Connect(t, proxy, "127.0.0.1", ep.Port)
	defer c.Close()

	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("hello socks5")
	if _, err := c.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != string(msg) {
		t.Errorf("echo mismatch: got %q want %q", got, msg)
	}
}

func TestSOCKS5RejectsBadVersion(t *testing.T) {
	proxy := startSocks5(t)
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	// Version 4 with one method: the server must drop the connection.
	_, _ = c.Write([]byte{0x04, 0x01, 0x00})
	buf := make([]byte, 2)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := io.ReadFull(c, buf)
	if n == 2 {
		t.Errorf("server replied to a non-SOCKS5 greeting: %v", buf)
	}
}

func TestSOCKS5ConnectFailureReplies(t *testing.T) {
	proxy := startSocks5(t)
	c, err := net.DialTimeout("tcp", proxy, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatalf("method reply: %v", err)
	}
	// CONNECT to a port nothing listens on.
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x01}
	_, _ = c.Write(req)
	buf := make([]byte, 10)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("connect reply: %v", err)
	}
	if buf[1] == 0x00 {
		t.Error("expected a failure reply for an unreachable destination")
	}
}

func TestPivotTaskSocks5Mode(t *testing.T) {
	body, _ := json.Marshal(pivotPayload{Action: "socks5", Listen: "127.0.0.1:0"})
	res := pivotTask(body)
	if res.ExitCode != 0 {
		t.Fatalf("pivot socks5 start failed: %+v", res)
	}
	addr, _ := res.Meta["listen"].(string)
	if addr == "" {
		t.Fatal("no listen address reported")
	}
	if mode, _ := res.Meta["mode"].(string); mode != "socks5" {
		t.Errorf("mode = %q, want socks5", mode)
	}
	pivotMu.Lock()
	pl, ok := pivotListeners[addr]
	pivotMu.Unlock()
	if !ok {
		t.Fatalf("listener %s not registered", addr)
	}

	// list must report it as SOCKS5.
	list := pivotTask([]byte(`{"action":"list"}`))
	if !strings.Contains(list.Stdout, "SOCKS5") {
		t.Errorf("list output missing SOCKS5: %q", list.Stdout)
	}

	// stop must tear it down.
	stop, _ := json.Marshal(pivotPayload{Action: "stop", Listen: addr})
	if res := pivotTask(stop); res.ExitCode != 0 {
		t.Fatalf("pivot stop failed: %+v", res)
	}
	if _, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		t.Error("listener still accepting after stop")
	}
	_ = pl
}

func TestPivotTaskStartRequiresTarget(t *testing.T) {
	res := pivotTask([]byte(`{"action":"start","listen":"127.0.0.1:0"}`))
	if res.ExitCode == 0 {
		t.Fatal("expected start without target to fail")
	}
	if !strings.Contains(res.Error, "target required") {
		t.Errorf("unexpected error: %q", res.Error)
	}
}

// ---------------------------------------------------------------------------
// Linux registry emulation tests (build-tagged to non-windows, but the store
// implementation only exists in xpl_linux.go, so guard on GOOS).
// ---------------------------------------------------------------------------

func TestRegistryStoreRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if res := registrySet("HKCU", `Software\Rmm`, "Foo", "bar", "SZ"); res.ExitCode != 0 {
		t.Fatalf("set: %+v", res)
	}
	q := registryQuery("HKCU", `Software\Rmm`)
	if q.ExitCode != 0 || !strings.Contains(q.Stdout, "Foo") || !strings.Contains(q.Stdout, "bar") {
		t.Fatalf("query after set: %+v", q)
	}
	if _, err := os.Stat(filepath.Join(home, ".rmm-registry.json")); err != nil {
		t.Errorf("store file not written: %v", err)
	}

	// Overwrite updates rather than duplicating.
	if res := registrySet("HKCU", `Software\Rmm`, "Foo", "baz", "SZ"); res.ExitCode != 0 {
		t.Fatalf("overwrite: %+v", res)
	}
	q = registryQuery("HKCU", `Software\Rmm`)
	if strings.Contains(q.Stdout, "bar") {
		t.Errorf("stale value survived overwrite: %q", q.Stdout)
	}
	if !strings.Contains(q.Stdout, "baz") {
		t.Errorf("new value missing: %q", q.Stdout)
	}

	// Delete a single value.
	if res := registryDelete("HKCU", `Software\Rmm`, "Foo"); res.ExitCode != 0 {
		t.Fatalf("delete value: %+v", res)
	}
	if q := registryQuery("HKCU", `Software\Rmm`); strings.Contains(q.Stdout, "Foo") {
		t.Errorf("value still present after delete: %q", q.Stdout)
	}
}

func TestRegistrySetRejectsBadTypes(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if res := registrySet("HKCU", `Software\X`, "N", "v", "NOTATYPE"); res.ExitCode == 0 {
		t.Error("expected unknown type to fail")
	}
	if res := registrySet("HKCU", `Software\X`, "N", "notanumber", "DWORD"); res.ExitCode == 0 {
		t.Error("expected non-numeric DWORD to fail")
	}
	if res := registrySet("HKCU", `Software\X`, "", "v", "SZ"); res.ExitCode == 0 {
		t.Error("expected empty name to fail")
	}
}

func TestRegistryQueryMissingKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	res := registryQuery("HKCU", `Software\DoesNotExist`)
	if res.ExitCode != 1 {
		t.Errorf("expected exit 1 for missing key, got %d (%q)", res.ExitCode, res.Stdout)
	}
}

func TestRegistryDeleteWholeKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_ = registrySet("HKCU", `Software\Del`, "A", "1", "SZ")
	_ = registrySet("HKCU", `Software\Del`, "B", "2", "SZ")
	if res := registryDelete("HKCU", `Software\Del`, ""); res.ExitCode != 0 {
		t.Fatalf("delete key: %+v", res)
	}
	if res := registryQuery("HKCU", `Software\Del`); res.ExitCode != 1 {
		t.Errorf("key should be gone, got %+v", res)
	}
}

// ---------------------------------------------------------------------------
// /proc credential parsing (Linux only).
// ---------------------------------------------------------------------------

func TestProcCredsSelf(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("/proc not available")
	}
	uid, gid, err := procCreds(os.Getpid())
	if err != nil {
		t.Fatalf("procCreds: %v", err)
	}
	if uid != os.Getuid() || gid != os.Getgid() {
		t.Errorf("procCreds = %d:%d, want %d:%d", uid, gid, os.Getuid(), os.Getgid())
	}
}

func TestProcCredsMissingPid(t *testing.T) {
	if _, err := os.Stat("/proc/self/status"); err != nil {
		t.Skip("/proc not available")
	}
	if _, _, err := procCreds(1 << 30); err == nil {
		t.Error("expected an error for a nonexistent pid")
	}
}
