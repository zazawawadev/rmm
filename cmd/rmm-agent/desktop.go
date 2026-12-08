package main

// desktop_start task handler: open the outbound WebSocket tunnel, stream frames,
// apply input events. Everything here degrades gracefully — a headless box
// reports the reason and exits instead of hanging the poll loop.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"rmm/internal/proto"
)

func desktopTask(a *agent, payload []byte) proto.TaskResult {
	if err := captureAvailable(); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: "desktop unavailable: " + err.Error()}
	}
	var p proto.DesktopStartPayload
	if err := json.Unmarshal(payload, &p); err != nil || p.Session == "" || p.Ticket == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad desktop_start payload"}
	}
	if time.Now().Unix() > p.Expires {
		return proto.TaskResult{ExitCode: -1, Error: "desktop ticket expired (agent clock or queue delay)"}
	}
	wsURL := desktopURL(a.serverURL, p.Session, p.Ticket)
	// Run the session detached so the task can report success immediately; the
	// tunnel is long-lived and must not block the poll loop.
	go func() {
		if err := runDesktopSession(wsURL, p.FPS, p.Quality, p.MaxWidth); err != nil {
			log.Printf("desktop session %s ended: %v", p.Session, err)
		}
	}()
	return proto.TaskResult{ExitCode: 0, Stdout: fmt.Sprintf("desktop session %s opened", p.Session)}
}

// desktopURL converts the C2 base URL into the ws endpoint with ticket query.
func desktopURL(serverURL, session, ticket string) string {
	base := strings.TrimRight(serverURL, "/")
	switch {
	case strings.HasPrefix(base, "https://"):
		base = "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		base = "ws://" + strings.TrimPrefix(base, "http://")
	}
	return base + "/api/v1/desktop?session=" + session + "&ticket=" + ticket
}

func runDesktopSession(wsURL string, fps, quality, maxWidth int) error {
	return runDesktopSessionWith(wsURL, fps, quality, maxWidth, "x11grab", "")
}

// runDesktopSessionWith allows a test to substitute the capture input
// (format "lavfi") while exercising the real tunnel, encoder and framing.
func runDesktopSessionWith(wsURL string, fps, quality, maxWidth int, format, input string) error {
	if fps <= 0 {
		fps = 15
	}
	if quality <= 0 {
		quality = 60
	}
	if maxWidth <= 0 {
		maxWidth = 1600
	}
	wc, err := dialWS(wsURL, 10*time.Second)
	if err != nil {
		return err
	}
	defer wc.close()

	var cap captureImpl
	if format == "x11grab" {
		cap, err = newCaptureImpl(fps, quality, maxWidth)
	} else {
		cap, err = newCaptureFrom(format, input, fps, quality, maxWidth)
	}
	if err != nil {
		_ = wc.sendJSON(proto.DesktopMsg{Type: proto.DesktopBye, Text: err.Error()})
		return err
	}
	defer cap.Close()
	w, h := cap.Size()

	_ = wc.sendJSON(proto.DesktopMsg{
		Type: proto.DesktopHello, Width: w, Height: h,
		Codec: "jpeg", Scale: 1,
	})

	frames := cap.frames()

	// Control reader: input/config/stop. Runs until the socket dies.
	ctrlErr := make(chan error, 1)
	go func() {
		for {
			m, _, err := wc.readMsg(60 * time.Second)
			if err != nil {
				ctrlErr <- err
				return
			}
			switch m.Type {
			case proto.DesktopInput:
				if m.Input != nil {
					if err := injectInput(m.Input); err != nil {
						log.Printf("desktop: input %s: %v", m.Input.Kind, err)
					}
				}
			case proto.DesktopStop:
				ctrlErr <- errStopSession
				return
			case proto.DesktopPing:
				_ = wc.sendJSON(proto.DesktopMsg{Type: proto.DesktopPong})
			}
		}
	}()

	interval := time.Second / time.Duration(fps)
	var seq uint32
	last := time.Now()
	for {
		select {
		case err := <-ctrlErr:
			if err == errStopSession {
				_ = wc.sendJSON(proto.DesktopMsg{Type: proto.DesktopBye, Text: "operator stop"})
				return nil
			}
			return err
		case img, ok := <-frames:
			if !ok {
				_ = wc.sendJSON(proto.DesktopMsg{Type: proto.DesktopBye, Text: "capture ended"})
				return fmt.Errorf("capture stream ended")
			}
			// Rate limit: ffmpeg may deliver faster than the negotiated fps.
			if time.Since(last) < interval {
				continue
			}
			last = time.Now()
			seq++
			if err := wc.sendFrame(proto.DesktopMsg{
				Type: proto.DesktopFrame, Seq: seq, Codec: "jpeg",
				Width: w, Height: h, TsMs: time.Now().UnixMilli(),
			}, img); err != nil {
				return err
			}
		}
	}
}

var errStopSession = errors.New("stop requested")
