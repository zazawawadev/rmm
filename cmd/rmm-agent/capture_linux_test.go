//go:build linux

package main

// Capture tests. The JPEG framing logic (readJPEG) is pure and always tested.
// The ffmpeg/X11 path needs a DISPLAY and is skipped on headless CI — the skip
// message says so explicitly so a green run is never mistaken for proof.

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestReadJPEGStream feeds synthetic scan data through the splitter, including
// the two cases that break naive implementations: 0xFF bytes inside entropy
// data (0xFF00 stuffing) and a restart marker (0xFFD0).
func TestReadJPEGStream(t *testing.T) {
	jpeg1 := []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, // SOI + APP0
		0xFF, 0xDA, 0x00, 0x08, // SOS
		0x12, 0xFF, 0x00, 0x34, // stuffed FF
		0xFF, 0xD0, // restart marker
		0x56, 0xFF, 0xD9} // EOI
	jpeg2 := []byte{0xFF, 0xD8, 0xAA, 0xFF, 0xD9}
	stream := append(append([]byte{}, jpeg1...), jpeg2...)

	// Pad the head with a stray 0xFF to prove the SOI scanner recovers.
	stream = append([]byte{0xFF, 0x00}, stream...)

	r := bufio.NewReaderSize(bytes.NewReader(stream), 64)
	f1, err := readJPEG(r)
	if err != nil {
		t.Fatalf("first frame: %v", err)
	}
	if !bytes.Equal(f1, jpeg1) {
		t.Fatalf("first frame mismatch:\n got %x\nwant %x", f1, jpeg1)
	}
	f2, err := readJPEG(r)
	if err != nil {
		t.Fatalf("second frame: %v", err)
	}
	if !bytes.Equal(f2, jpeg2) {
		t.Fatalf("second frame mismatch:\n got %x\nwant %x", f2, jpeg2)
	}
}

func TestReadJPEGTruncated(t *testing.T) {
	r := bufio.NewReader(bytes.NewReader([]byte{0xFF, 0xD8, 0x11, 0x22}))
	if _, err := readJPEG(r); err == nil {
		t.Fatal("truncated stream should error, not hang or return bytes")
	}
}

// TestCaptureAvailableWithNoBackend asserts the error is informative when there
// is genuinely no capture source. With a Wayland compositor present, capture
// IS available — "no DISPLAY" is no longer synonymous with "headless".
func TestCaptureAvailableWithNoBackend(t *testing.T) {
	if os.Getenv("DISPLAY") != "" {
		t.Skip("DISPLAY set: X capture is available")
	}
	if os.Getenv("WAYLAND_DISPLAY") != "" && captureAvailable() == nil {
		t.Skip("Wayland compositor present: capture legitimately available")
	}
	err := captureAvailable()
	if err == nil {
		t.Fatal("expected an error with neither DISPLAY nor a capture-capable compositor")
	}
	// The message must say what to fix: no DISPLAY, no Wayland session, a
	// compositor without wlr-screencopy, or an agent built without cgo.
	msg := err.Error()
	named := false
	for _, hint := range []string{"DISPLAY", "WAYLAND", "screencopy", "cgo"} {
		if bytes.Contains([]byte(msg), []byte(hint)) {
			named = true
			break
		}
	}
	if !named {
		t.Fatalf("error should name what is missing, got %q", msg)
	}
}

// TestCaptureRealFrames captures through whichever backend is selected. On this
// host the ffmpeg/lavfi pipeline test (TestCapturePipelineFromLavfi) already
// proves the encoder; this one proves a live backend.
func TestCaptureRealFrames(t *testing.T) {
	if err := captureAvailable(); err != nil {
		t.Skipf("SKIPPED (not a pass, capture unverified here): %v", err)
	}
	if _, err := exec.LookPath("xdotool"); err != nil {
		t.Logf("note: xdotool missing, X input injection not exercised")
	}
	c, err := newCaptureImpl(5, 50, 640)
	if err != nil {
		t.Fatalf("newCapture: %v", err)
	}
	defer c.Close()

	select {
	case img, ok := <-c.frames():
		if !ok {
			t.Fatal("frame stream closed immediately")
		}
		if len(img) < 100 || img[0] != 0xFF || img[1] != 0xD8 {
			t.Fatalf("not a JPEG (len=%d, head=%x)", len(img), img[:min(4, len(img))])
		}
		if img[len(img)-2] != 0xFF || img[len(img)-1] != 0xD9 {
			t.Fatalf("JPEG missing EOI (len=%d)", len(img))
		}
		cw, ch := c.Size()
		t.Logf("captured a real %d-byte JPEG at %dx%d", len(img), cw, ch)
	case <-time.After(10 * time.Second):
		t.Fatal("no frame within 10s")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// TestCapturePipelineFromLavfi exercises the REAL ffmpeg -> mjpeg -> readJPEG
// path using a synthetic source. No X server needed, so this always runs and
// proves the encoder settings and the frame splitter agree.
func TestCapturePipelineFromLavfi(t *testing.T) {
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		t.Skip("ffmpeg not installed")
	}
	c, err := newCaptureFrom("lavfi", "testsrc=size=320x240:rate=10", 10, 50, 640)
	if err != nil {
		t.Fatalf("newCaptureFrom: %v", err)
	}
	defer c.Close()

	frames := c.frames()
	for i := 0; i < 3; i++ {
		select {
		case img, ok := <-frames:
			if !ok {
				t.Fatal("frame stream closed early")
			}
			if len(img) < 4 || img[0] != 0xFF || img[1] != 0xD8 {
				t.Fatalf("frame %d not a JPEG: %x", i, img[:4])
			}
			if img[len(img)-2] != 0xFF || img[len(img)-1] != 0xD9 {
				t.Fatalf("frame %d missing EOI (len=%d)", i, len(img))
			}
			t.Logf("frame %d: %d bytes", i, len(img))
		case <-time.After(15 * time.Second):
			t.Fatalf("no frame %d within 15s", i)
		}
	}
}
