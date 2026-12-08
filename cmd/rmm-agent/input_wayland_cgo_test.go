//go:build linux && cgo

package main

// Wayland input injection tests.
//
// Honest scope: these verify that events are accepted by the compositor's
// virtual-input manager and that key mapping is correct. They do NOT verify that
// a cursor visibly moved, because a headless kiosk compositor (Cage) neither
// composites the cursor nor has focusable content to observe.
//
// Compositors without wlr-virtual-* (e.g. Cage 0.2.0) are skipped loudly.

import (
	"os"
	"strings"
	"testing"

	"rmm/internal/proto"
)

func TestWaylandKeycodeMapping(t *testing.T) {
	cases := map[string]uint32{
		"a": 30, "b": 48, "m": 50, "q": 16, "w": 17, "z": 44, "s": 31, "t": 20, "o": 24,
		"0": 11, "1": 2, "9": 10,
		"Return": 28, "Escape": 1, "Tab": 15, "space": 57,
		"Up": 103, "Down": 108, "Left": 105, "Right": 106,
		"F1": 59, "F12": 88,
	}
	for name, want := range cases {
		got, ok := linuxKeycode(name)
		if !ok {
			t.Errorf("%q: not mapped", name)
			continue
		}
		if got != want {
			t.Errorf("%q: got %d want %d", name, got, want)
		}
	}
	if _, ok := linuxKeycode("NotAKey"); ok {
		t.Error("bogus key name mapped")
	}
}

func TestWaylandInputInjection(t *testing.T) {
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		t.Skip("SKIPPED (not a pass): no WAYLAND_DISPLAY")
	}
	if _, err := getWaylandInput(); err != nil {
		t.Skipf("SKIPPED (not a pass, compositor lacks wlr-virtual-input): %v", err)
	}

	events := []proto.InputEvent{
		{Kind: "mouse_move", X: 10, Y: 10},
		{Kind: "mouse_down", Button: 1},
		{Kind: "mouse_up", Button: 1},
		{Kind: "wheel", Delta: 1},
		{Kind: "key_down", Key: "Return"},
		{Kind: "key_up", Key: "Return"},
		{Kind: "text", Text: "hi"},
	}
	for i := range events {
		if err := injectInputWayland(&events[i], 1280, 720); err != nil {
			// A compositor may expose only one of the two managers (Cage 0.2
			// has neither). That is a capability gap, not a code defect.
			if strings.Contains(err.Error(), "no virtual keyboard") ||
				strings.Contains(err.Error(), "no virtual pointer") {
				t.Skipf("SKIPPED (not a pass): compositor lacks %s: %v",
					events[i].Kind, err)
			}
			t.Fatalf("%s: %v", events[i].Kind, err)
		}
	}
	t.Logf("all %d input event kinds accepted by the compositor", len(events))
}
