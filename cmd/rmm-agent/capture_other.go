//go:build !linux

// Screen capture + input injection stubs for non-Linux platforms.
//
// These exist so the agent cross-compiles. Real implementations are Phase 3
// follow-ups requiring target-OS validation:
//   windows: BitBlt/DXGI Desktop Duplication + SendInput
//   darwin:  CGDisplayStream/ScreenCaptureKit + CGEvent (needs Accessibility)

package main

import (
	"fmt"
	"runtime"

	"rmm/internal/proto"
)

type capture struct{}

type captureImpl interface {
	frames() <-chan []byte
	Size() (int, int)
	Close()
}

func newCaptureImpl(fps, quality, maxWidth int) (captureImpl, error) {
	return nil, fmt.Errorf("screen capture not implemented on %s yet", runtime.GOOS)
}

func newCapture(fps, quality, maxWidth int) (*capture, error) {
	return nil, fmt.Errorf("screen capture not implemented on %s yet", runtime.GOOS)
}

// newCaptureFrom exists so the shared session runner compiles everywhere; on
// these platforms capture is not implemented, so it always errors.
func newCaptureFrom(format, input string, fps, quality, maxWidth int) (*capture, error) {
	return nil, fmt.Errorf("screen capture not implemented on %s yet", runtime.GOOS)
}

func (c *capture) frames() <-chan []byte { return nil }
func (c *capture) Size() (int, int)      { return 0, 0 }
func (c *capture) Close()                {}

func injectInput(e *proto.InputEvent) error {
	return fmt.Errorf("input injection not implemented on %s yet", runtime.GOOS)
}

func captureAvailable() error {
	return fmt.Errorf("screen capture not implemented on %s yet", runtime.GOOS)
}
