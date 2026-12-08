//go:build linux

// Screen capture + input injection for Linux.
//
// Capture: spawns `ffmpeg -f x11grab` (an external process) and reads JPEG
// frames off stdout. This avoids cgo and a libX11 dependency, and ffmpeg already
// handles X11 SHM/randr. If ffmpeg or DISPLAY is missing, capture is
// unavailable and the tunnel reports it rather than hanging.
//
// Input: uses `xdotool` if present. No XTEST binding via cgo in v1; xdotool is
// the pragmatic 90% path and keeps the binary static.

package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"rmm/internal/proto"
)

type capture struct {
	cmd    *exec.Cmd
	out    io.ReadCloser
	cancel context.CancelFunc
	w, h   int
	mu     sync.Mutex
}

func screenSize() (int, int) {
	// xrandr --current | head -2 -> "  1920x1080+0+0"
	if out, err := exec.Command("xrandr", "--current").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if i := strings.Index(line, "x"); i > 0 {
				fields := strings.Fields(line)
				if len(fields) == 0 {
					continue
				}
				f := fields[0]
				if plus := strings.IndexByte(f, '+'); plus > 0 {
					f = f[:plus]
				}
				parts := strings.SplitN(f, "x", 2)
				if len(parts) == 2 {
					w, e1 := strconv.Atoi(parts[0])
					h, e2 := strconv.Atoi(parts[1])
					if e1 == nil && e2 == nil && w > 0 && h > 0 {
						return w, h
					}
				}
			}
		}
	}
	return 1280, 720 // sane fallback; frame header is corrected from xrandr
}

// captureImpl is the common shape of both Linux backends.
type captureImpl interface {
	frames() <-chan []byte
	Size() (int, int)
	Close()
}

// newCaptureImpl selects a backend:
//
//	RMM_CAPTURE=wayland -> grim on a headless wlroots compositor (no X server)
//	RMM_CAPTURE=x11     -> ffmpeg x11grab
//	unset               -> x11 if DISPLAY is set, else wayland if available
func newCaptureImpl(fps, quality, maxWidth int) (captureImpl, error) {
	if os.Getenv("RMM_CAPTURE") == "wayland" {
		return newScreencopyCapture(fps, quality, maxWidth)
	}
	if os.Getenv("DISPLAY") == "" {
		if wc, err := newScreencopyCapture(fps, quality, maxWidth); err == nil {
			return wc, nil
		}
		return nil, fmt.Errorf("no DISPLAY and Wayland capture unavailable (set RMM_CAPTURE=wayland)")
	}
	return newCapture(fps, quality, maxWidth)
}

func newCapture(fps, quality, maxWidth int) (*capture, error) {
	if os.Getenv("DISPLAY") == "" {
		return nil, fmt.Errorf("no DISPLAY: headless endpoint, desktop unavailable")
	}
	if _, err := exec.LookPath("ffmpeg"); err != nil {
		return nil, fmt.Errorf("ffmpeg not installed")
	}
	return newCaptureFrom("x11grab", os.Getenv("DISPLAY"), fps, quality, maxWidth)
}

// newCaptureFrom starts ffmpeg against an arbitrary input. format is "x11grab"
// for real use; tests pass "lavfi" to exercise the whole encoder+splitter path
// without an X server.
func newCaptureFrom(format, input string, fps, quality, maxWidth int) (*capture, error) {
	w, h := screenSize()
	if raw := os.Getenv("RMM_SCREEN_WIDTH"); raw != "" {
		// Deterministic size for tests / odd endpoints where xrandr is absent.
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			w = n
			if rawH, err := strconv.Atoi(os.Getenv("RMM_SCREEN_HEIGHT")); err == nil && rawH > 0 {
				h = rawH
			} else {
				h = w * 9 / 16
			}
		}
	}
	if maxWidth > 0 && w > maxWidth {
		h = h * maxWidth / w
		w = maxWidth
	}
	if fps <= 0 {
		fps = 15
	}
	if quality <= 0 || quality > 100 {
		quality = 60
	}
	ctx, cancel := context.WithCancel(context.Background())
	// -framerate is an x11grab input option. Passing it to other demuxers
	// (lavfi in tests) makes ffmpeg exit with "Option framerate not found",
	// which surfaces as an immediate EOF on the frame stream.
	inArgs := []string{"-f", format}
	if format == "x11grab" {
		inArgs = append(inArgs, "-framerate", strconv.Itoa(fps))
	}
	inArgs = append(inArgs, "-i", input)
	args := append([]string{"-loglevel", "error"}, inArgs...)
	args = append(args,
		"-vf", fmt.Sprintf("scale=%d:%d", w, h),
		"-c:v", "mjpeg", "-q:v", strconv.Itoa(31-quality*30/100),
		"-flush_packets", "1",
		"-f", "image2pipe", "pipe:1",
	)
	c := exec.CommandContext(ctx, "ffmpeg", args...)
	stdout, err := c.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := c.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("ffmpeg start: %w", err)
	}
	cap := &capture{cmd: c, out: stdout, cancel: cancel, w: w, h: h}
	return cap, nil
}

// frames emits one JPEG per iteration on the returned channel. The caller owns
// the channel and must drain it until closed.
func (c *capture) frames() <-chan []byte {
	out := make(chan []byte, 2)
	rd := bufio.NewReaderSize(c.out, 1<<20)
	go func() {
		defer close(out)
		for {
			img, err := readJPEG(rd)
			if err != nil {
				return
			}
			out <- img
		}
	}()
	return out
}

// readJPEG scans for SOI..EOI so we never depend on ffmpeg's chunking.
func readJPEG(r *bufio.Reader) ([]byte, error) {
	var buf bytes.Buffer
	// Find SOI (FF D8)
	for buf.Len() < 2 {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		if buf.Len() == 0 && b != 0xFF {
			continue
		}
		if buf.Len() == 1 && b != 0xD8 {
			buf.Reset()
			if b == 0xFF {
				buf.WriteByte(b)
			}
			continue
		}
		buf.WriteByte(b)
	}
	inScan := false
	for {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		buf.WriteByte(b)
		if buf.Len() > 8<<20 {
			return nil, fmt.Errorf("jpeg too large")
		}
		if b == 0xFF {
			next, err := r.Peek(1)
			if err != nil {
				return nil, err
			}
			switch next[0] {
			case 0xDA: // SOS - entropy data follows
				inScan = true
			case 0xD9: // EOI
				buf.WriteByte(0xD9)
				_, _ = r.ReadByte()
				return buf.Bytes(), nil
			}
		}
		if inScan && b == 0xFF {
			// keep scanning; 0x00 stuffing and restart markers live here
			inScan = true
		}
	}
}

func (c *capture) Size() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.w, c.h
}

func (c *capture) Close() {
	c.cancel()
	if c.out != nil {
		_ = c.out.Close()
	}
	if c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}
	_, _ = c.cmd.Process.Wait()
}

// injectInput applies one operator input event. Wayland uses the native
// wlr-virtual-pointer/keyboard path; X sessions fall back to xdotool.
func injectInput(e *proto.InputEvent) error {
	if os.Getenv("WAYLAND_DISPLAY") != "" {
		w, h := screenSize()
		if err := injectInputWayland(e, w, h); err == nil {
			return nil
		} else if os.Getenv("DISPLAY") == "" {
			return err
		}
		// Wayland injection unavailable but X is present: fall through.
	}
	if _, err := exec.LookPath("xdotool"); err != nil {
		return fmt.Errorf("no Wayland virtual input and xdotool not installed")
	}
	var args []string
	switch e.Kind {
	case "mouse_move":
		args = []string{"mousemove", strconv.Itoa(e.X), strconv.Itoa(e.Y)}
	case "mouse_down":
		args = []string{"mousedown", strconv.Itoa(btn(e.Button))}
	case "mouse_up":
		args = []string{"mouseup", strconv.Itoa(btn(e.Button))}
	case "wheel":
		btnN := "4"
		n := e.Delta
		if n < 0 {
			btnN = "5"
			n = -n
		}
		if n == 0 {
			n = 1
		}
		args = []string{"click", "--repeat", strconv.Itoa(n), btnN}
	case "key_down":
		args = []string{"keydown", e.Key}
	case "key_up":
		args = []string{"keyup", e.Key}
	case "text":
		args = []string{"type", "--clearmodifiers", "--", e.Text}
	default:
		return fmt.Errorf("unknown input kind %q", e.Kind)
	}
	if len(args) == 0 {
		return nil
	}
	return exec.Command("xdotool", args...).Run()
}

func btn(b int) int {
	if b <= 0 {
		return 1
	}
	return b
}

// captureAvailable reports whether a desktop stream is possible here.
func captureAvailable() error {
	mode := os.Getenv("RMM_CAPTURE")
	switch mode {
	case "wayland":
		return captureAvailableWayland()
	case "x11", "":
		if mode == "" && os.Getenv("DISPLAY") == "" {
			if err := captureAvailableWayland(); err == nil {
				return nil
			}
			return fmt.Errorf("no DISPLAY and no Wayland session")
		}
		if os.Getenv("DISPLAY") == "" {
			return fmt.Errorf("no DISPLAY: headless endpoint, desktop unavailable")
		}
		if _, err := exec.LookPath("ffmpeg"); err != nil {
			return fmt.Errorf("ffmpeg not installed")
		}
		return nil
	default:
		return fmt.Errorf("unknown RMM_CAPTURE=%q (use x11 or wayland)", mode)
	}
}

var _ = time.Second
