// Interactive shell wire contract.
//
// Same outbound-WebSocket model as desktop/tunnel: the agent dials out after a
// shell_start task, then the socket carries a PTY stream in both directions.
//
// Message envelope (proto.DesktopMsg-style): JSON header + optional binary
// payload attached to the same frame (Len carries the payload size).
package proto

const (
	// either direction
	ShellData   = "data"   // header (no fields) + binary payload = terminal bytes
	ShellResize = "resize" // {rows, cols}
	ShellExit   = "exit"   // agent -> server: process exited; Code carries status
	ShellBye    = "bye"    // graceful close
	ShellPing   = "ping"
	ShellPong   = "pong"
)

// ShellMsg is the JSON header of one shell message.
type ShellMsg struct {
	Type    string `json:"type"`
	Session string `json:"session,omitempty"`
	Len     int    `json:"len,omitempty"` // binary payload bytes in this frame
	Rows    int    `json:"rows,omitempty"`
	Cols    int    `json:"cols,omitempty"`
	Code    int    `json:"code,omitempty"`
	Err     string `json:"err,omitempty"`
}

// ShellStartPayload is the shell_start task body the agent receives.
type ShellStartPayload struct {
	Session  string `json:"session"`
	Ticket   string `json:"ticket"`
	Expires  int64  `json:"expires_at"`
	Shell    string `json:"shell,omitempty"` // "" = auto ($SHELL / /bin/sh / cmd.exe)
	Rows     int    `json:"rows,omitempty"`
	Cols     int    `json:"cols,omitempty"`
}
