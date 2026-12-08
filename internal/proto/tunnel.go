// Network tunnel wire contract: port forwarding and SOCKS5.
//
// The agent is egress-only (never accepts an inbound port), so every tunnel is
// dialed OUT by the agent after a `tunnel_start` task, exactly like the desktop
// tunnel. One WebSocket multiplexes many TCP streams with a 4-byte stream id,
// which is what makes SOCKS5 and multi-connection port-forward work over a
// single socket (Havoc's COMMAND_PIVOT / COMMAND_SOCKET, Sliver's portfwd/socks5).
//
// Modes:
//   - "socks5"  : agent accepts SOCKS5 handshakes tunneled from the operator and
//                 dials whatever destination the operator requests (forward SOCKS).
//   - "portfwd" : a single fixed destination; the operator connects locally and
//                 every byte is relayed to target_host:target_port from the agent.
//
// Direction of setup:
//   operator -> server listener -> (WS, stream) -> agent -> dials target
package proto

// Tunnel message types. Stable: they appear in audit logs.
const (
	TunHello   = "hello"   // agent -> server: ready, lists capabilities
	TunOpen    = "open"    // server -> agent: open stream N to Dest
	TunOpened  = "opened"  // agent -> server: stream N connected
	TunData    = "data"    // either direction: header (Stream) + binary payload
	TunClose   = "close"   // either direction: half/whole close for stream N
	TunError   = "error"   // agent -> server: stream N failed to connect
	TunBye     = "bye"     // graceful tunnel shutdown
	TunPing    = "ping"
	TunPong    = "pong"
)

// TunnelMsg is the JSON header of one tunnel message. Binary payloads (stream
// bytes) travel in the payload section of the same frame, keyed by Stream.
type TunnelMsg struct {
	Type    string `json:"type"`
	Session string `json:"session,omitempty"`
	Stream  uint32 `json:"stream,omitempty"`
	// Dest is the requested target for TunOpen ("host:port"). Empty for
	// portfwd mode, where the agent uses its configured target.
	Dest string `json:"dest,omitempty"`
	// Mode/Listen echo the task config back in TunHello for the console.
	Mode   string `json:"mode,omitempty"`
	Listen string `json:"listen,omitempty"`
	Err    string `json:"err,omitempty"`
}

// TunnelStartPayload is the tunnel_start task body the agent receives.
type TunnelStartPayload struct {
	Session  string `json:"session"`
	Ticket   string `json:"ticket"`
	Expires  int64  `json:"expires_at"`
	Mode     string `json:"mode"`      // "socks5" | "portfwd"
	Target   string `json:"target"`    // portfwd: "host:port"; "" for socks5
}

// TunnelSession is the operator-facing view of a tunnel.
type TunnelSession struct {
	Session   string `json:"session"`
	AgentID   string `json:"agent_id"`
	Mode      string `json:"mode"`
	State     string `json:"state"` // waiting | live | closed
	CreatedAt int64  `json:"created_at"`
	Streams   uint64 `json:"streams"`
	BytesIn   uint64 `json:"bytes_in"`
	BytesOut  uint64 `json:"bytes_out"`
}
