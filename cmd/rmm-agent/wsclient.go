package main

// Client-side WebSocket adapter over internal/ws.

import (
	"time"

	"rmm/internal/proto"
	rws "rmm/internal/ws"
)

type wsClient struct {
	*rws.Conn
}

func dialWS(rawURL string, timeout time.Duration) (*wsClient, error) {
	c, err := rws.Dial(rawURL, timeout)
	if err != nil {
		return nil, err
	}
	return &wsClient{Conn: c}, nil
}

func (w *wsClient) sendJSON(v any) error { return w.SendJSON(v) }

func (w *wsClient) sendFrame(h proto.DesktopMsg, payload []byte) error {
	if payload != nil {
		h.Len = len(payload)
	}
	return w.SendEnvelope(h, payload)
}

func (w *wsClient) readMsg(timeout time.Duration) (proto.DesktopMsg, []byte, error) {
	var h proto.DesktopMsg
	op, data, err := w.ReadMessage(timeout)
	if err != nil {
		return h, nil, err
	}
	payload, err := rws.DecodeEnvelope(op, data, &h)
	return h, payload, err
}

func (w *wsClient) close() { _ = w.Close() }

// sendEnvelope writes a tunnel header plus optional payload in one frame.
func (w *wsClient) sendEnvelope(h proto.TunnelMsg, payload []byte) error {
	return w.SendEnvelope(h, payload)
}

// readTunnel reads one tunnel message.
func (w *wsClient) readTunnel(timeout time.Duration) (proto.TunnelMsg, []byte, error) {
	var h proto.TunnelMsg
	op, data, err := w.ReadMessage(timeout)
	if err != nil {
		return h, nil, err
	}
	payload, err := rws.DecodeEnvelope(op, data, &h)
	return h, payload, err
}

// sendShell / readShell mirror the tunnel helpers for the shell contract.
func (w *wsClient) sendShell(h proto.ShellMsg, payload []byte) error {
	if payload != nil {
		h.Len = len(payload)
	}
	return w.SendEnvelope(h, payload)
}

func (w *wsClient) readShell(timeout time.Duration) (proto.ShellMsg, []byte, error) {
	var h proto.ShellMsg
	op, data, err := w.ReadMessage(timeout)
	if err != nil {
		return h, nil, err
	}
	payload, err := rws.DecodeEnvelope(op, data, &h)
	return h, payload, err
}
