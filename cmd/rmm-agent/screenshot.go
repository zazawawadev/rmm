// screenshot task: grab exactly ONE frame and return it as JPEG.
//
// Deliberately separate from desktop_start (Havoc makes the same split with
// COMMAND_SCREENSHOT vs its desktop/screen-view feature). A full tunnel opens a
// long-lived WebSocket, needs a ticket handshake and streams at 15 fps; when an
// operator just wants to see "what does this box look like right now", that is
// far too much machinery — and on a fleet page a thumbnail must cost one
// request, not a session.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"rmm/internal/proto"
)

// screenshotTimeout bounds how long we wait for the capture backend to emit its
// first frame. ffmpeg x11grab typically produces one in <300 ms; 10 s is the
// "something is wrong, do not wedge the poll loop" boundary.
const screenshotTimeout = 10 * time.Second

type screenshotPayload struct {
	Quality  int `json:"quality"`   // JPEG quality 1-100, default 60
	MaxWidth int `json:"max_width"` // downscale to at most this, 0 = native
	TimeoutSec int `json:"timeout_sec"`
}

func screenshotTask(payload []byte) proto.TaskResult {
	p := screenshotPayload{Quality: 60, TimeoutSec: int(screenshotTimeout / time.Second)}
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &p); err != nil {
			return proto.TaskResult{ExitCode: -1, Error: "bad screenshot payload"}
		}
	}
	if p.Quality <= 0 || p.Quality > 100 {
		p.Quality = 60
	}
	if p.TimeoutSec <= 0 {
		p.TimeoutSec = int(screenshotTimeout / time.Second)
	}

	if err := captureAvailable(); err != nil {
		return proto.TaskResult{ExitCode: -1, Error: "capture unavailable: " + err.Error()}
	}

	cap, err := newCaptureImpl(1, p.Quality, p.MaxWidth)
	if err != nil {
		return proto.TaskResult{ExitCode: -1, Error: "capture start: " + err.Error()}
	}
	defer cap.Close()

	var frame []byte
	select {
	case frame, _ = <-cap.frames():
	case <-time.After(time.Duration(p.TimeoutSec) * time.Second):
		return proto.TaskResult{ExitCode: -1, Error: fmt.Sprintf("no frame within %ds", p.TimeoutSec)}
	}
	if len(frame) == 0 {
		return proto.TaskResult{ExitCode: -1, Error: "capture returned an empty frame"}
	}

	w, h := cap.Size()
	// Binary travels in DataB64 (see proto.TaskResult); Stdout also carries the
	// base64 for older servers that predate the field, and Stderr documents the
	// dimensions. Meta makes the size machine-readable for the console.
	return proto.TaskResult{
		ExitCode: 0,
		Stdout:   base64.StdEncoding.EncodeToString(frame),
		Stderr:   fmt.Sprintf("jpeg %dx%d %d bytes", w, h, len(frame)),
		DataB64:  base64.StdEncoding.EncodeToString(frame),
		DataMime: "image/jpeg",
		Meta: map[string]any{
			"width": w, "height": h, "bytes": len(frame), "format": "jpeg",
		},
	}
}
