// Network reconnaissance task kinds: ifconfig, netstat.
//
// Covers Sliver's `ifconfig` / `netstat` and Havoc's COMMAND_NET, without a
// tunnel — these are plain one-shot tasks whose JSON result the console renders.
// Port forwarding and SOCKS live in tunnel.go (they need a long-lived socket).
package main

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"rmm/internal/proto"
)

// ---- ifconfig -------------------------------------------------------------

type ifaceInfo struct {
	Name  string   `json:"name"`
	MAC   string   `json:"mac,omitempty"`
	Flags []string `json:"flags,omitempty"`
	MTU   int      `json:"mtu,omitempty"`
	Addrs []string `json:"addrs"` // CIDR strings, e.g. "192.168.1.5/24"
}

// ifconfigTask enumerates interfaces via net.Interfaces (no shelling out), so
// it is identical on every target and needs no cgo.
func ifconfigTask(_ []byte) proto.TaskResult {
	ifs, err := net.Interfaces()
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: err.Error()}
	}
	out := make([]ifaceInfo, 0, len(ifs))
	for _, ifc := range ifs {
		info := ifaceInfo{Name: ifc.Name, MAC: ifc.HardwareAddr.String(), MTU: ifc.MTU}
		for _, f := range []struct {
			bit  net.Flags
			name string
		}{
			{net.FlagUp, "up"}, {net.FlagBroadcast, "broadcast"},
			{net.FlagLoopback, "loopback"}, {net.FlagPointToPoint, "pointtopoint"},
			{net.FlagMulticast, "multicast"}, {net.FlagRunning, "running"},
		} {
			if ifc.Flags&f.bit != 0 {
				info.Flags = append(info.Flags, f.name)
			}
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			info.Addrs = append(info.Addrs, a.String())
		}
		if info.Addrs == nil {
			info.Addrs = []string{}
		}
		out = append(out, info)
	}
	b, _ := json.Marshal(out)
	return proto.TaskResult{ExitCode: 0, Stdout: string(b),
		Meta: map[string]any{"count": len(out)}}
}

// ---- netstat --------------------------------------------------------------

type connInfo struct {
	Proto  string `json:"proto"`            // tcp, tcp6, udp, udp6
	Local  string `json:"local"`
	Remote string `json:"remote"`
	State  string `json:"state,omitempty"` // LISTEN, ESTABLISHED, ...
	PID    int    `json:"pid,omitempty"`
}

// netstatTask lists listening sockets and established connections.
// Payload: {"listen_only":bool}. Uses /proc/net on Linux and the native tools
// elsewhere; returns structured JSON either way.
func netstatTask(payload []byte) proto.TaskResult {
	var p struct {
		ListenOnly bool `json:"listen_only"`
	}
	if len(payload) > 0 {
		_ = json.Unmarshal(payload, &p)
	}
	conns := collectConns()
	if p.ListenOnly {
		kept := conns[:0]
		for _, c := range conns {
			if c.State == "LISTEN" || c.State == "" && strings.HasPrefix(c.Proto, "udp") {
				kept = append(kept, c)
			}
		}
		conns = kept
	}
	b, _ := json.Marshal(conns)
	return proto.TaskResult{ExitCode: 0, Stdout: string(b),
		Meta: map[string]any{"count": len(conns), "os": runtime.GOOS}}
}

// collectConns returns TCP/UDP sockets. Linux parses /proc/net/*; other OSes
// fall back to `netstat -an` (best effort, still structured).
func collectConns() []connInfo {
	var out []connInfo
	if runtime.GOOS == "linux" {
		out = append(out, parseProcNet("/proc/net/tcp", "tcp")...)
		out = append(out, parseProcNet("/proc/net/tcp6", "tcp6")...)
		out = append(out, parseProcNet("/proc/net/udp", "udp")...)
		out = append(out, parseProcNet("/proc/net/udp6", "udp6")...)
	} else {
		out = parseNetstatCmd()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Local < out[j].Local
	})
	return out
}

// tcpStates maps /proc/net/tcp st column to a name.
var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

func parseProcNet(path, proto string) []connInfo {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	b := string(raw)
	lines := strings.Split(b, "\n")
	var out []connInfo
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local := hexAddrToIP(f[1])
		remote := hexAddrToIP(f[2])
		st := tcpStates[f[3]]
		if st == "" {
			st = f[3]
		}
		out = append(out, connInfo{Proto: proto, Local: local, Remote: remote, State: st})
	}
	return out
}

// hexAddrToIP converts a /proc/net/tcp "0100007F:1F90" address to "127.0.0.1:8080".
func hexAddrToIP(s string) string {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return s
	}
	hexIP, hexPort := s[:i], s[i+1:]
	port, _ := strconv.ParseUint(hexPort, 16, 16)
	ip := make(net.IP, 0, 16)
	switch len(hexIP) {
	case 8: // IPv4, little-endian word order
		b := make([]byte, 4)
		for k := 0; k < 4; k++ {
			v, _ := strconv.ParseUint(hexIP[k*2:k*2+2], 16, 8)
			b[3-k] = byte(v)
		}
		ip = append(ip, b...)
	case 32: // IPv6, four little-endian 32-bit words
		for w := 0; w < 4; w++ {
			word := hexIP[w*8 : w*8+8]
			for k := 0; k < 4; k++ {
				v, _ := strconv.ParseUint(word[k*2:k*2+2], 16, 8)
				ip = append(ip, byte(v))
			}
		}
		// Per-word byte swap to host order.
		for w := 0; w < 4; w++ {
			ip[w*4], ip[w*4+3] = ip[w*4+3], ip[w*4]
			ip[w*4+1], ip[w*4+2] = ip[w*4+2], ip[w*4+1]
		}
	default:
		return s
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

// parseNetstatCmd is the non-Linux fallback: parse `netstat -an`.
//
// Column layouts differ by platform, so every index is bounds-checked:
//   Linux/BSD : "tcp  0  0 1.2.3.4:22 5.6.7.8:9 ESTABLISHED"  (6 fields)
//   Windows   : "  TCP    0.0.0.0:135    0.0.0.0:0    LISTENING" (4 fields)
//   macOS     : "tcp4  0 0  1.2.3.4.22  *.*  LISTEN"           (6 fields)
//
// The original code required len(f) >= 4 but then read f[4] and f[3]
// unconditionally, which panicked on Windows where a valid LISTENING row has
// exactly four fields.
func parseNetstatCmd() []connInfo {
	out, err := exec.Command("netstat", "-an").Output()
	if err != nil {
		return nil
	}
	var conns []connInfo
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		proto := strings.ToLower(f[0])
		if !strings.HasPrefix(proto, "tcp") && !strings.HasPrefix(proto, "udp") {
			continue
		}
		// Windows puts the local address at index 1, Linux/BSD at index 3.
		localIdx := 3
		if isWindowsNetstatRow(proto, f) {
			localIdx = 1
		}
		if len(f) <= localIdx+1 {
			continue
		}
		c := connInfo{Proto: proto, Local: f[localIdx], Remote: f[localIdx+1]}
		if len(f) > localIdx+2 {
			c.State = f[localIdx+2]
		}
		conns = append(conns, c)
	}
	return conns
}

// isWindowsNetstatRow detects the Windows layout, where the protocol token is
// immediately followed by the local address ("TCP 0.0.0.0:135 ...") rather than
// by the rx/tx queue counters that Linux/BSD emit.
func isWindowsNetstatRow(proto string, f []string) bool {
	if len(f) < 2 {
		return false
	}
	// Linux/BSD: f[1] and f[2] are numeric queue depths.
	_, e1 := strconv.Atoi(f[1])
	_, e2 := strconv.Atoi(f[2])
	return e1 != nil || e2 != nil
}
