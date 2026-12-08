// Agent-side network tunnel: port forwarding and SOCKS5 over one multiplexed
// WebSocket. The agent dials OUT (egress only) after a tunnel_start task.
//
// Streams are keyed by a uint32 id. The server opens stream N with TunOpen and
// names the destination; the agent dials it and replies TunOpened. Bytes then
// flow as TunData frames tagged with the same stream id, and TunClose tears the
// stream down. This mirrors the desktop tunnel's lifecycle but is duplex.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"rmm/internal/proto"
)

func tunnelTask(a *agent, payload []byte) proto.TaskResult {
	var p proto.TunnelStartPayload
	if err := json.Unmarshal(payload, &p); err != nil || p.Session == "" || p.Ticket == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad tunnel_start payload"}
	}
	if p.Mode != "socks5" && p.Mode != "portfwd" {
		return proto.TaskResult{ExitCode: -1, Error: "bad tunnel mode: " + p.Mode}
	}
	if time.Now().Unix() > p.Expires {
		return proto.TaskResult{ExitCode: -1, Error: "tunnel ticket expired"}
	}
	wsURL := tunnelURL(a.serverURL, p.Session, p.Ticket)
	go func() {
		if err := runTunnel(wsURL, p.Mode, p.Target); err != nil {
			log.Printf("tunnel %s ended: %v", p.Session, err)
		}
	}()
	return proto.TaskResult{ExitCode: 0, Stdout: fmt.Sprintf("tunnel %s opened (%s)", p.Session, p.Mode)}
}

func tunnelURL(serverURL, session, ticket string) string {
	base := strings.TrimRight(serverURL, "/")
	switch {
	case strings.HasPrefix(base, "https://"):
		base = "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		base = "ws://" + strings.TrimPrefix(base, "http://")
	}
	return base + "/api/v1/tunnel?session=" + session + "&ticket=" + ticket
}

// tunnelStream is one proxied TCP connection on the agent side.
type tunnelStream struct {
	id   uint32
	conn net.Conn
	// dest is the fixed target for portfwd, or the SOCKS-requested dest.
	dest string
}

// runTunnel connects the tunnel and pumps frames until the socket closes.
func runTunnel(wsURL, mode, target string) error {
	wc, err := dialWS(wsURL, 10*time.Second)
	if err != nil {
		return err
	}
	defer wc.close()

	if err := wc.SendJSON(proto.TunnelMsg{Type: proto.TunHello, Mode: mode, Listen: target}); err != nil {
		return err
	}

	var (
		// wmu serialises frame writes: control goroutines and per-stream
		// readers all send on the same socket.
		wmu sync.Mutex
	)
	send := func(h proto.TunnelMsg, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		if payload != nil {
			return wc.sendEnvelope(h, payload)
		}
		return wc.SendJSON(h)
	}

	streams := map[uint32]*tunnelStream{}
	var smu sync.Mutex
	closeStream := func(id uint32) {
		smu.Lock()
		st := streams[id]
		delete(streams, id)
		smu.Unlock()
		if st != nil {
			_ = st.conn.Close()
		}
	}

	// Main read loop.
	for {
		m, payload, err := wc.readTunnel(0) // no per-read timeout: idle is normal
		if err != nil {
			break
		}
		switch m.Type {
		case proto.TunOpen:
			id := m.Stream
			dest := m.Dest
			if mode == "portfwd" {
				dest = target
			}
			go func() {
				conn, derr := net.DialTimeout("tcp", dest, 10*time.Second)
				if derr != nil {
					_ = send(proto.TunnelMsg{Type: proto.TunError, Stream: id, Err: derr.Error()}, nil)
					return
				}
				smu.Lock()
				streams[id] = &tunnelStream{id: id, conn: conn, dest: dest}
				smu.Unlock()
				if err := send(proto.TunnelMsg{Type: proto.TunOpened, Stream: id, Dest: dest}, nil); err != nil {
					closeStream(id)
					return
				}
				// Pump agent<-target -> server.
				buf := make([]byte, 32<<10)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						if err := send(proto.TunnelMsg{Type: proto.TunData, Stream: id},
							buf[:n]); err != nil {
							break
						}
					}
					if rerr != nil {
						break
					}
				}
				_ = send(proto.TunnelMsg{Type: proto.TunClose, Stream: id}, nil)
				closeStream(id)
			}()

		case proto.TunData:
			smu.Lock()
			st := streams[m.Stream]
			smu.Unlock()
			if st != nil && len(payload) > 0 {
				if _, werr := st.conn.Write(payload); werr != nil {
					_ = send(proto.TunnelMsg{Type: proto.TunClose, Stream: m.Stream}, nil)
					closeStream(m.Stream)
				}
			}

		case proto.TunClose:
			closeStream(m.Stream)

		case proto.TunBye:
			smu.Lock()
			for _, st := range streams {
				_ = st.conn.Close()
			}
			smu.Unlock()
			return nil

		case proto.TunPing:
			_ = send(proto.TunnelMsg{Type: proto.TunPong}, nil)
		}
	}
	// Socket died: tear down every stream.
	smu.Lock()
	for _, st := range streams {
		_ = st.conn.Close()
	}
	smu.Unlock()
	return nil
}

// ---- rportfwd (reverse port forward) ---------------------------------------
//
// Reverse forwarding needs no server involvement: the agent listens on a local
// address and forwards every accepted connection to a target reachable from the
// agent. It is a plain task (blocking until cancelled) rather than a tunnel.
//
// Payload: {"listen":"127.0.0.1:9000","target":"127.0.0.1:22","max_conns":N}
// The task returns immediately and the listener runs detached; a second task
// with action "stop" (see stopReverseForward) tears it down.

type reverseForward struct {
	ln     net.Listener
	listen string
	target string
}

var (
	rfMu      sync.Mutex
	rfForwards = map[string]*reverseForward{}
)

func reverseForwardTask(payload []byte) proto.TaskResult {
	var p struct {
		Action   string `json:"action"` // start (default) | stop | list
		Listen   string `json:"listen"`
		Target   string `json:"target"`
	}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "bad rportfwd payload"}
		}
	}
	switch p.Action {
	case "", "start":
		if p.Listen == "" || p.Target == "" {
			return proto.TaskResult{ExitCode: -1, Error: "listen and target required"}
		}
		ln, err := net.Listen("tcp", p.Listen)
		if err != nil {
			return proto.TaskResult{ExitCode: -1, Error: err.Error()}
		}
		key := p.Listen
		rfMu.Lock()
		rfForwards[key] = &reverseForward{ln: ln, listen: p.Listen, target: p.Target}
		rfMu.Unlock()
		go acceptReverseForward(ln, p.Target)
		return proto.TaskResult{ExitCode: 0,
			Stdout: fmt.Sprintf("rportfwd %s -> %s", p.Listen, p.Target),
			Meta:   map[string]any{"listen": p.Listen, "target": p.Target}}
	case "stop":
		rfMu.Lock()
		rf := rfForwards[p.Listen]
		delete(rfForwards, p.Listen)
		rfMu.Unlock()
		if rf == nil {
			return proto.TaskResult{ExitCode: -1, Error: "no such listener " + p.Listen}
		}
		_ = rf.ln.Close()
		return proto.TaskResult{ExitCode: 0, Stdout: "stopped " + p.Listen}
	case "list":
		rfMu.Lock()
		out := make([]map[string]string, 0, len(rfForwards))
		for _, rf := range rfForwards {
			out = append(out, map[string]string{"listen": rf.listen, "target": rf.target})
		}
		rfMu.Unlock()
		b, _ := json.Marshal(out)
		return proto.TaskResult{ExitCode: 0, Stdout: string(b),
			Meta: map[string]any{"count": len(out)}}
	default:
		return proto.TaskResult{ExitCode: -1, Error: "bad rportfwd action: " + p.Action}
	}
}

func acceptReverseForward(ln net.Listener, target string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return // listener closed
		}
		go func(c net.Conn) {
			defer c.Close()
			up, err := net.DialTimeout("tcp", target, 10*time.Second)
			if err != nil {
				return
			}
			defer up.Close()
			pipeBoth(c, up)
		}(c)
	}
}

// pipeBoth copies in both directions until either side closes.
func pipeBoth(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
}
