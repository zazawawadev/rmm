package main

// Server-side WebSocket adapter over internal/ws. The desktop hub only needs:
// upgrade, a JSON envelope send, and a read that returns a decoded
// proto.DesktopMsg plus any binary payload.

import (
	"net/http"
	"time"

	"rmm/internal/proto"
	rws "rmm/internal/ws"
)

type wsConn struct {
	*rws.Conn
}

func upgradeWS(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	c, err := rws.Upgrade(w, r)
	if err != nil {
		return nil, err
	}
	return &wsConn{Conn: c}, nil
}

func (c *wsConn) sendJSON(v any) error { return c.SendJSON(v) }

// trySend returns false when the peer is gone; the hub then drops the frame.
func (c *wsConn) trySend(h proto.DesktopMsg, payload []byte) bool {
	if payload != nil {
		h.Len = len(payload)
	}
	return c.SendEnvelope(h, payload) == nil
}

func (c *wsConn) readMsg() (proto.DesktopMsg, []byte, error) {
	var h proto.DesktopMsg
	op, data, err := c.ReadMessage(60 * time.Second)
	if err != nil {
		return h, nil, err
	}
	if op == rws.OpClose {
		return h, nil, rws.ErrClosed
	}
	payload, err := rws.DecodeEnvelope(op, data, &h)
	return h, payload, err
}

func (c *wsConn) close() { _ = c.Close() }

// readTunnelMsg reads a tunnel-enveloped message (contrast readMsg = desktop).
func (c *wsConn) readTunnelMsg() (proto.TunnelMsg, []byte, error) {
	var h proto.TunnelMsg
	op, data, err := c.ReadMessage(0)
	if err != nil {
		return h, nil, err
	}
	if op == rws.OpClose {
		return h, nil, rws.ErrClosed
	}
	payload, err := rws.DecodeEnvelope(op, data, &h)
	return h, payload, err
}

// readShellMsg reads a shell-enveloped message.
func readShellMsg(c *wsConn) (proto.ShellMsg, []byte, error) {
	var h proto.ShellMsg
	op, data, err := c.ReadMessage(0)
	if err != nil {
		return h, nil, err
	}
	if op == rws.OpClose {
		return h, nil, rws.ErrClosed
	}
	payload, err := rws.DecodeEnvelope(op, data, &h)
	return h, payload, err
}
