//go:build linux

// Wayland/headless screen capture, alternative to capture_linux.go's x11grab.
//
// Why this exists: x11grab needs a real X server (`Xvfb` is not packaged for
// AlmaLinux 10), which makes desktop testing on a headless server impossible.
// ffmpeg's `kmsgrab` needs DRM master and root. A **headless wlroots compositor**
// (sway/wayfire in headless mode) is free, needs no subscription, no GPU, and
// no display hardware — and `wf-recorder`/`grim` read from it over the
// wlr-screencopy protocol, which is what this backend uses via `grim` stills
// driven at the target frame rate.
//
// Enable with RMM_CAPTURE=wayland. Selection happens in newCapture().

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// waylandCapture grabs stills with `grim`. Frame rate is capped by the grim
// round trip (~15-40 fps on a small surface), which matches the tunnel default.
type waylandCapture struct {
	w, h int
	fps  int
}

func newWaylandCapture(fps, maxWidth int) (*waylandCapture, error) {
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil, fmt.Errorf("WAYLAND_DISPLAY not set: no Wayland session")
	}
	if _, err := exec.LookPath("grim"); err != nil {
		return nil, fmt.Errorf("grim not installed (dnf install grim)")
	}
	w, h := screenSize()
	if maxWidth > 0 && w > maxWidth {
		h = h * maxWidth / w
		w = maxWidth
	}
	if fps <= 0 {
		fps = 10
	}
	return &waylandCapture{w: w, h: h, fps: fps}, nil
}

func (c *waylandCapture) Size() (int, int) { return c.w, c.h }

func (c *waylandCapture) frames() <-chan []byte {
	out := make(chan []byte, 2)
	interval := time.Second / time.Duration(c.fps)
	go func() {
		defer close(out)
		for {
			start := time.Now()
			// Ask grim for a PNG at the target size, then transcode to JPEG with
			// ffmpeg. Two processes per frame is acceptable at these rates and
			// avoids a cgo/libpng dependency in the agent.
			img, err := grimJPEG(c.w, c.h)
			if err != nil {
				return
			}
			select {
			case out <- img:
			case <-time.After(2 * time.Second):
				return // nobody is consuming; stop burning CPU
			}
			if d := interval - time.Since(start); d > 0 {
				time.Sleep(d)
			}
		}
	}()
	return out
}

func grimJPEG(w, h int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	grim := exec.CommandContext(ctx, "grim",
		"-s", "0.9999", // scale factor; we resize with ffmpeg below
		"-t", "png", "-")
	png, err := grim.Output()
	if err != nil {
		return nil, fmt.Errorf("grim: %w", err)
	}
	ff := exec.CommandContext(ctx, "ffmpeg",
		"-loglevel", "error",
		"-f", "png_pipe", "-i", "pipe:0",
		"-vf", "scale="+strconv.Itoa(w)+":"+strconv.Itoa(h),
		"-c:v", "mjpeg", "-q:v", "8",
		"-f", "image2pipe", "pipe:1")
	ff.Stdin = bytes.NewReader(png)
	return ff.Output()
}

func (c *waylandCapture) Close() {}

// captureAvailableWayland reports whether native wlr-screencopy capture can run.
// The real check is a connection attempt; see canScreencopy() in the cgo file.
func captureAvailableWayland() error {
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		return fmt.Errorf("WAYLAND_DISPLAY not set")
	}
	return canScreencopy()
}
