//go:build linux && cgo

package main

// Live test against a real Wayland compositor advertising wlr-screencopy.
// Start one with:  XDG_RUNTIME_DIR=/tmp/nest WAYLAND_DISPLAY=wayland-0 ./cage -d -- weston-terminal
// (or any wlroots/cage/sway session). Skipped loudly when absent.

import (
	"bytes"
	"image"
	"image/jpeg"
	"os"
	"testing"
	"time"
)

func TestScreencopyRealFrame(t *testing.T) {
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		t.Skip("SKIPPED (not a pass): WAYLAND_DISPLAY unset, no compositor to capture")
	}
	c, err := newScreencopyCapture(10, 60, 0)
	if err != nil {
		t.Skipf("SKIPPED (not a pass): %v", err)
	}
	defer c.Close()
	t.Logf("capture size %dx%d", c.w, c.h)

	select {
	case img := <-c.frames():
		if len(img) < 100 {
			t.Fatalf("suspiciously small frame: %d bytes", len(img))
		}
		if img[0] != 0xFF || img[1] != 0xD8 {
			t.Fatalf("not a JPEG: %x", img[:4])
		}
		dec, err := jpeg.Decode(bytes.NewReader(img))
		if err != nil {
			t.Fatalf("jpeg decode: %v", err)
		}
		b := dec.Bounds()
		if b.Dx() == 0 || b.Dy() == 0 {
			t.Fatalf("decoded to %v", b)
		}
		// A compositor with a terminal open must produce a non-uniform image.
		if isUniform(dec) {
			t.Fatal("frame is a single flat colour: capture returned nothing useful")
		}
		t.Logf("captured %d-byte JPEG, decoded %dx%d, non-uniform", len(img), b.Dx(), b.Dy())
	case <-time.After(15 * time.Second):
		t.Fatal("no frame within 15s")
	}
}

// isUniform reports whether every sampled pixel has the same colour.
func isUniform(img image.Image) bool {
	b := img.Bounds()
	var r0, g0, b0 uint32
	first := true
	for y := b.Min.Y; y < b.Max.Y; y += 4 {
		for x := b.Min.X; x < b.Max.X; x += 4 {
			r, g, bb, _ := img.At(x, y).RGBA()
			if first {
				r0, g0, b0, first = r, g, bb, false
				continue
			}
			if r != r0 || g != g0 || bb != b0 {
				return false
			}
		}
	}
	return true
}
