//go:build linux && !cgo

package main

import (
	"fmt"

	"rmm/internal/proto"
)

// Without cgo there is no native Wayland input injection.
func injectInputWayland(e *proto.InputEvent, sw, sh int) error {
	return fmt.Errorf("wayland input injection requires cgo (build with CGO_ENABLED=1)")
}
