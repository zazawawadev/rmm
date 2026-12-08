package main

// Browser-facing live viewer: a page the operator (or the VS Code integrated
// browser) opens to watch and control a desktop session.
//
// This is deliberately dependency-free vanilla JS — no SPA build step. It is
// the reference client for the tunnel protocol and doubles as the manual test
// harness: if this page shows a moving desktop and clicks land, the whole chain
// (hub -> agent -> compositor -> back) works.
//
// Routes (registered in main.go):
//
//	GET /admin/api/v1/desktop/{session}/view   -> HTML page
//	GET /admin/api/v1/desktop/{session}/ws     -> tunnel (already existed)

import (
	"html/template"
	"net/http"
	"strings"
)

// viewerHTML is rendered with the session id only. Everything else is fetched
// over the WebSocket, so the page works for any session without server state.
var viewerTmpl = template.Must(template.New("viewer").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>rmm · desktop · {{.Session}}</title>
<style>
  :root { color-scheme: dark; }
  body { margin:0; background:#111; color:#ddd; font:13px/1.4 system-ui,sans-serif;
         display:flex; flex-direction:column; height:100vh; }
  header { padding:8px 12px; background:#1b1b1b; border-bottom:1px solid #333;
           display:flex; gap:14px; align-items:center; }
  header b { color:#fff; } .muted { color:#888; }
  #ok { color:#4ade80; } #bad { color:#f87171; }
  main { flex:1; display:flex; align-items:center; justify-content:center;
         overflow:auto; padding:8px; }
  canvas { max-width:100%; max-height:100%; background:#000; outline:1px solid #333;
           cursor:crosshair; image-rendering:pixelated; }
  footer { padding:6px 12px; background:#1b1b1b; border-top:1px solid #333;
           color:#888; font-size:12px; }
</style>
</head>
<body>
<header>
  <b>desktop</b>
  <span class="muted">{{.Session}}</span>
  <span id="status">connecting…</span>
  <span class="muted" id="stats"></span>
  <label class="muted"><input type="checkbox" id="ctrl" checked> control</label>
</header>
<main><canvas id="c" width="1280" height="720"></canvas></main>
<footer>
  Click the canvas to focus, then type. Mouse buttons and wheel are forwarded.
  <span class="muted">(stop with the Stop button when done)</span>
  <button id="stop">Stop session</button>
</footer>
<script>
(() => {
  const canvas = document.getElementById('c');
  const ctx = canvas.getContext('2d');
  const statusEl = document.getElementById('status');
  const statsEl = document.getElementById('stats');
  const ctrlEl = document.getElementById('ctrl');

  const session = {{.SessionJSON}};
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(proto + '//' + location.host +
    '/admin/api/v1/desktop/' + encodeURIComponent(session) + '/ws');
  ws.binaryType = 'arraybuffer';

  let screenW = 1280, screenH = 720, frames = 0, bytes = 0, t0 = Date.now();
  let lastSeq = 0;

  function setStatus(text, ok) {
    statusEl.textContent = text;
    statusEl.id = ok ? 'ok' : 'bad';
  }

  // Envelope: [4-byte BE header length][JSON header][payload]
  function decode(buf) {
    const dv = new DataView(buf);
    const hl = dv.getUint32(0, false);
    const header = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, 4, hl)));
    const payload = new Uint8Array(buf, 4 + hl);
    return { header, payload };
  }

  ws.onopen = () => setStatus('connected', true);
  ws.onclose = () => setStatus('closed', false);
  ws.onerror = () => setStatus('error', false);

  ws.onmessage = (ev) => {
    if (typeof ev.data === 'string') return;
    const { header, payload } = decode(ev.data);
    if (header.type === 'hello') {
      screenW = header.w || screenW; screenH = header.h || screenH;
      canvas.width = screenW; canvas.height = screenH;
      setStatus('live ' + screenW + '×' + screenH, true);
      return;
    }
    if (header.type === 'bye') { setStatus('ended: ' + (header.text || ''), false); return; }
    if (header.type !== 'frame') return;

    lastSeq = header.seq || lastSeq;
    const blob = new Blob([payload], { type: 'image/jpeg' });
    createImageBitmap(blob).then((bmp) => {
      if (canvas.width !== bmp.width || canvas.height !== bmp.height) {
        // A resize mid-session: keep the canvas in step with the stream.
        canvas.width = bmp.width; canvas.height = bmp.height;
      }
      screenW = bmp.width; screenH = bmp.height;
      ctx.drawImage(bmp, 0, 0);
      bmp.close();
      frames++; bytes += payload.length;
      const dt = (Date.now() - t0) / 1000;
      if (dt > 0.5) {
        statsEl.textContent = (frames / dt).toFixed(1) + ' fps · ' +
          Math.round(bytes / dt / 1024) + ' KiB/s · seq ' + lastSeq;
        frames = 0; bytes = 0; t0 = Date.now();
      }
    });
  };

  function send(msg) {
    if (ws.readyState === 1) ws.send(JSON.stringify(msg));
  }

  // Map a canvas-relative event to absolute screen coordinates.
  function pos(ev) {
    const r = canvas.getBoundingClientRect();
    return {
      x: Math.round((ev.clientX - r.left) * (screenW / r.width)),
      y: Math.round((ev.clientY - r.top) * (screenH / r.height)),
    };
  }
  const canControl = () => ctrlEl.checked && ws.readyState === 1;

  canvas.addEventListener('mousemove', (ev) => {
    if (!canControl()) return;
    const p = pos(ev);
    send({ type: 'input', input: { kind: 'mouse_move', x: p.x, y: p.y } });
  });
  canvas.addEventListener('mousedown', (ev) => {
    ev.preventDefault();
    if (!canControl()) return;
    send({ type: 'input', input: { kind: 'mouse_down', button: ev.button + 1 } });
  });
  canvas.addEventListener('mouseup', (ev) => {
    if (!canControl()) return;
    send({ type: 'input', input: { kind: 'mouse_up', button: ev.button + 1 } });
  });
  canvas.addEventListener('wheel', (ev) => {
    if (!canControl()) return;
    ev.preventDefault();
    send({ type: 'input', input: { kind: 'wheel', delta: ev.deltaY < 0 ? 1 : -1 } });
  }, { passive: false });
  canvas.addEventListener('contextmenu', (ev) => ev.preventDefault());
  canvas.tabIndex = 0;

  const KEYNAMES = {
    Enter: 'Return', Escape: 'Escape', Backspace: 'Backspace', Tab: 'Tab',
    ' ': 'space', ArrowUp: 'Up', ArrowDown: 'Down', ArrowLeft: 'Left',
    ArrowRight: 'Right', Delete: 'Delete', Home: 'Home', End: 'End',
    Shift: 'Shift_L', Control: 'Control_L', Alt: 'Alt_L', Meta: 'Super_L',
  };
  function keyName(ev) {
    if (KEYNAMES[ev.key]) return KEYNAMES[ev.key];
    if (/^F([1-9]|1[0-2])$/.test(ev.key)) return ev.key;
    if (ev.key.length === 1) return ev.key;
    return null;
  }
  canvas.addEventListener('keydown', (ev) => {
    if (!canControl()) return;
    const k = keyName(ev);
    if (!k) return;
    ev.preventDefault();
    send({ type: 'input', input: { kind: 'key_down', key: k } });
  });
  canvas.addEventListener('keyup', (ev) => {
    if (!canControl()) return;
    const k = keyName(ev);
    if (!k) return;
    ev.preventDefault();
    send({ type: 'input', input: { kind: 'key_up', key: k } });
  });

  document.getElementById('stop').addEventListener('click', () => {
    send({ type: 'stop' });
    setStatus('stopping…', false);
  });
})();
</script>
</body></html>
`))

// handleDesktopViewer serves the viewer page.
func (s *server) handleDesktopViewer(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/admin/api/v1/desktop/")
	sid := strings.TrimSuffix(rest, "/view")
	if sid == "" || sid == rest {
		writeErr(w, http.StatusBadRequest, "missing session")
		return
	}
	if s.desktop.get(sid) == nil {
		writeErr(w, http.StatusNotFound, "unknown session")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	// Sessions ids are hex, but escape anyway: the value goes into JS.
	if err := viewerTmpl.Execute(w, map[string]any{
		"Session":     sid,
		"SessionJSON": template.JS(strconvQuote(sid)),
	}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// strconvQuote returns a JSON string literal for a session id. html/template
// handles JS escaping, but building the literal explicitly keeps the template
// readable and avoids passing a raw string into a JS context.
func strconvQuote(s string) string {
	b := make([]byte, 0, len(s)+2)
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			b = append(b, '\\', c)
		default:
			if c < 0x20 {
				b = append(b, '\\', 'u', '0', '0', hexDigit(c>>4), hexDigit(c&0xF))
			} else {
				b = append(b, c)
			}
		}
	}
	return string(append(b, '"'))
}

func hexDigit(v byte) byte {
	if v < 10 {
		return '0' + v
	}
	return 'a' + v - 10
}
