// Remote desktop wire contract: an outbound WebSocket tunnel opened BY the agent
// after receiving a desktop_start task.
//
// Transport decision (2026-12-06, supersedes the D2 long-poll-only rule for this
// feature only): the agent dials out to /api/v1/desktop (outbound 443, never an
// inbound port), then the connection is upgraded to full duplex. Everything the
// operator sees and every input event travels over that single socket.
//
// Message envelope: JSON header line + optional binary payload attached to the
// same WebSocket frame (we send header and payload as two frames back-to-back
// only for large images; the header always carries PayloadLen so the peer knows
// to expect a follow-up frame).
package proto

// DesktopMsgType enumerates tunnel messages. Keep these stable: they are part
// of the signed handshake transcript and appear in audit logs.
const (
	// agent -> server
	DesktopHello     = "hello"  // handshake ack: session id, screen size, caps
	DesktopFrame     = "frame"  // header (seq, codec, w, h, len) + binary payload
	DesktopCursor    = "cursor" // optional pointer position/visibility
	DesktopClipboard = "clip"   // text clipboard sync (both directions)
	DesktopBye       = "bye"    // graceful close with reason

	// server -> agent
	DesktopStart  = "start"  // begin capture; carries fps/max width
	DesktopInput  = "input"  // keyboard/mouse event (see InputEvent)
	DesktopConfig = "config" // live retune: fps, quality, max width
	DesktopStop   = "stop"   // operator closed the session

	// either direction
	DesktopPing = "ping"
	DesktopPong = "pong"
)

// DesktopMsg is the JSON header of one tunnel message.
type DesktopMsg struct {
	Type    string `json:"type"`
	Session string `json:"session,omitempty"`

	// handshake
	Capabilities []string `json:"capabilities,omitempty"` // capture: "ddx","x11","kms","quartz"
	Width        int      `json:"w,omitempty"`
	Height       int      `json:"h,omitempty"`
	Scale        int      `json:"scale,omitempty"` // integer downscale divisor (1 = native)

	// frame
	Seq   uint32 `json:"seq,omitempty"`
	Codec string `json:"codec,omitempty"` // "jpeg" | "h264idr" (v2)
	Len   int    `json:"len,omitempty"`   // binary payload bytes in the NEXT frame
	TsMs  int64  `json:"ts_ms,omitempty"`

	// config
	FPS      int `json:"fps,omitempty"`
	Quality  int `json:"quality,omitempty"` // jpeg quality 1-100
	MaxWidth int `json:"max_width,omitempty"`

	// control
	Input   *InputEvent `json:"input,omitempty"`
	Text    string      `json:"text,omitempty"`     // clipboard / bye reason
	ClipDir string      `json:"clip_dir,omitempty"` // "get" | "set"

	Err string `json:"err,omitempty"`
}

// InputEvent is one operator input action. Coordinates are already mapped into
// the endpoint's screen space by the console (it knows Width/Height/Scale from
// the hello/frame header), so the agent never has to guess the scale factor.
type InputEvent struct {
	Kind   string   `json:"kind"` // mouse_move|mouse_down|mouse_up|wheel|key_down|key_up|text
	X      int      `json:"x,omitempty"`
	Y      int      `json:"y,omitempty"`
	Button int      `json:"button,omitempty"` // 1=left 2=middle 3=right
	Delta  int      `json:"delta,omitempty"`  // wheel ticks (positive = up)
	Key    string   `json:"key,omitempty"`    // X11 keysym name, e.g. "Return","a","Shift_L"
	Text   string   `json:"text,omitempty"`   // kind=text: literal UTF-8 to type
	Mods   []string `json:"mods,omitempty"`   // held modifiers for key events
}

// DesktopTicket is the short-lived credential the agent presents to open the
// tunnel. It is minted by the server and delivered inside the desktop_start task
// payload, so possession proves the task was fetched over the authenticated
// long-poll channel. Single use, ~60s TTL.
type DesktopTicket struct {
	Session   string `json:"session"`
	Ticket    string `json:"ticket"` // 32 random bytes, base64url
	ExpiresAt int64  `json:"expires_at"`
}

// DesktopStartPayload is the desktop_start task body the agent receives.
type DesktopStartPayload struct {
	Session  string `json:"session"`
	Ticket   string `json:"ticket"`
	Expires  int64  `json:"expires_at"`
	FPS      int    `json:"fps"`
	Quality  int    `json:"quality"`
	MaxWidth int    `json:"max_width"`
}

// DesktopSession is the operator-facing view of a live tunnel.
type DesktopSession struct {
	Session   string `json:"session"`
	AgentID   string `json:"agent_id"`
	State     string `json:"state"` // waiting | live | closed
	CreatedAt int64  `json:"created_at"`
	LastSeq   uint32 `json:"last_seq"`
	Width     int    `json:"w"`
	Height    int    `json:"h"`
	Frames    uint64 `json:"frames"`
	Viewers   int    `json:"viewers"`
}
