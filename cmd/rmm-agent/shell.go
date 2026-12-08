// Shell task: open an outbound WebSocket, run a PTY-backed shell, and pump bytes
// in both directions. The agent dials OUT (egress only), exactly like the
// desktop and tunnel tunnels.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"rmm/internal/proto"
)

func shellTask(a *agent, payload []byte) proto.TaskResult {
	var p proto.ShellStartPayload
	if err := json.Unmarshal(payload, &p); err != nil || p.Session == "" || p.Ticket == "" {
		return proto.TaskResult{ExitCode: -1, Error: "bad shell_start payload"}
	}
	if time.Now().Unix() > p.Expires {
		return proto.TaskResult{ExitCode: -1, Error: "shell ticket expired"}
	}
	wsURL := shellURL(a.serverURL, p.Session, p.Ticket)
	go func() {
		if err := runShell(wsURL, p.Shell, p.Rows, p.Cols); err != nil {
			log.Printf("shell %s ended: %v", p.Session, err)
		}
	}()
	return proto.TaskResult{ExitCode: 0, Stdout: fmt.Sprintf("shell %s opened", p.Session)}
}

func shellURL(serverURL, session, ticket string) string {
	base := strings.TrimRight(serverURL, "/")
	switch {
	case strings.HasPrefix(base, "https://"):
		base = "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		base = "ws://" + strings.TrimPrefix(base, "http://")
	}
	return base + "/api/v1/shell?session=" + session + "&ticket=" + ticket
}

func runShell(wsURL, shell string, rows, cols int) error {
	t, err := openPTY()
	if err != nil {
		return err
	}
	defer t.Close()
	cmd, err := t.start(shell)
	if err != nil {
		return err
	}
	if rows > 0 && cols > 0 {
		_ = t.Resize(rows, cols)
	}

	wc, err := dialWS(wsURL, 10*time.Second)
	if err != nil {
		return err
	}
	defer wc.close()

	var wmu sync.Mutex
	send := func(h proto.ShellMsg, payload []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return wc.sendShell(h, payload)
	}

	_ = send(proto.ShellMsg{Type: proto.ShellData}, []byte(fmt.Sprintf("\x1b[2J\x1b[H"))) // clear

	// PTY -> server
	go func() {
		buf := make([]byte, 16<<10)
		for {
			n, rerr := t.Read(buf)
			if n > 0 {
				if err := send(proto.ShellMsg{Type: proto.ShellData}, buf[:n]); err != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
	}()

	// server -> PTY + resize/bye control
	for {
		h, payload, err := wc.readShell(0)
		if err != nil {
			break
		}
		switch h.Type {
		case proto.ShellData:
			if len(payload) > 0 {
				_, _ = t.Write(payload)
			}
		case proto.ShellResize:
			_ = t.Resize(h.Rows, h.Cols)
		case proto.ShellBye:
			goto done
		case proto.ShellPing:
			_ = send(proto.ShellMsg{Type: proto.ShellPong}, nil)
		}
	}
done:
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	_ = send(proto.ShellMsg{Type: proto.ShellExit}, nil)
	return nil
}
