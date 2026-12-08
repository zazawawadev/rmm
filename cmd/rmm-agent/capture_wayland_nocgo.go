//go:build linux && !cgo

package main

import "fmt"

// Without cgo there is no native Wayland capture. Report honestly rather than
// silently falling back to something that cannot work.

func canScreencopy() error {
	return fmt.Errorf("wayland capture requires cgo (build with CGO_ENABLED=1)")
}

type screencopyCapture struct{}

func newScreencopyCapture(fps, quality, maxWidth int) (*screencopyCapture, error) {
	return nil, canScreencopy()
}

func (c *screencopyCapture) frames() <-chan []byte { return nil }
func (c *screencopyCapture) Size() (int, int)      { return 0, 0 }
func (c *screencopyCapture) Close()                {}
