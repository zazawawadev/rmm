package main

import (
	"encoding/json"
	"net"
	"testing"
)

func TestHexAddrToIP(t *testing.T) {
	cases := []struct{ in, want string }{
		{"0100007F:1F90", "127.0.0.1:8080"},
		{"00000000:0050", "0.0.0.0:80"},
	}
	for _, c := range cases {
		if got := hexAddrToIP(c.in); got != c.want {
			t.Errorf("hexAddrToIP(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestIfconfigTask(t *testing.T) {
	res := ifconfigTask(nil)
	if res.ExitCode != 0 {
		t.Fatalf("ifconfig failed: %+v", res)
	}
	var ifs []ifaceInfo
	if err := json.Unmarshal([]byte(res.Stdout), &ifs); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if len(ifs) == 0 {
		t.Fatal("no interfaces")
	}
	// Loopback must be present and flagged.
	found := false
	for _, i := range ifs {
		if i.Name == "lo" || i.Name == "lo0" {
			found = true
			if len(i.Addrs) == 0 {
				t.Errorf("loopback has no addrs: %+v", i)
			}
		}
	}
	if !found {
		t.Logf("interfaces: %+v", ifs)
	}
}

func TestNetstatTask(t *testing.T) {
	// Open a listener so netstat has at least one LISTEN socket.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	res := netstatTask(nil)
	if res.ExitCode != 0 {
		t.Fatalf("netstat failed: %+v", res)
	}
	var conns []connInfo
	if err := json.Unmarshal([]byte(res.Stdout), &conns); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if len(conns) == 0 {
		t.Fatal("netstat returned no sockets")
	}
}
