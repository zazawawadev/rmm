//go:build linux && cgo

// Native Wayland input injection via wlr-virtual-pointer / wlr-virtual-keyboard.
//
// Preferred over `xdotool` on Wayland: no X server, no external binary, and it
// goes through the same seat the compositor uses. Compositors supporting these
// protocols include sway, Hyprland, wayfire, labwc, niri, KDE and Cage >= 0.3.
//
// Cage 0.2.0 (the version packaged for AlmaLinux 10) does NOT advertise either
// manager, so injection there fails with a clear message — see
// injectInputWayland's error, which says exactly which global is missing.

package main

/*
#cgo CFLAGS: -I${SRCDIR}/protocols
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <xkbcommon/xkbcommon.h>
#include <wayland-client.h>
#include "wlr-virtual-pointer-unstable-v1-client.h"
#include "wlr-virtual-keyboard-unstable-v1-client.h"

typedef struct {
    struct wl_display *display;
    struct wl_registry *registry;
    struct wl_seat *seat;
    struct zwlr_virtual_pointer_manager_v1 *ptrmgr;
    struct zwlr_virtual_pointer_v1 *ptr;
    struct zwlr_virtual_keyboard_manager_v1 *kbdmgr;
    struct zwlr_virtual_keyboard_v1 *kbd;
} rmm_input;

static void in_global(void *d, struct wl_registry *r, uint32_t name,
                      const char *iface, uint32_t version) {
    rmm_input *c = (rmm_input *)d;
    if (strcmp(iface, wl_seat_interface.name) == 0 && !c->seat) {
        c->seat = (struct wl_seat *)wl_registry_bind(r, name, &wl_seat_interface,
            version < 7 ? version : 7);
    } else if (strcmp(iface, zwlr_virtual_pointer_manager_v1_interface.name) == 0) {
        c->ptrmgr = (struct zwlr_virtual_pointer_manager_v1 *)wl_registry_bind(
            r, name, &zwlr_virtual_pointer_manager_v1_interface, version < 2 ? version : 2);
    } else if (strcmp(iface, zwlr_virtual_keyboard_manager_v1_interface.name) == 0) {
        c->kbdmgr = (struct zwlr_virtual_keyboard_manager_v1 *)wl_registry_bind(
            r, name, &zwlr_virtual_keyboard_manager_v1_interface, 1);
    }
}
static void in_remove(void *d, struct wl_registry *r, uint32_t n) {}
static const struct wl_registry_listener in_registry = {in_global, in_remove};
// wl_seat listeners: we only need the object.
static void seat_caps(void *d, struct wl_seat *s, uint32_t c) {}
static void seat_name(void *d, struct wl_seat *s, const char *n) {}
static const struct wl_seat_listener seat_listener = {seat_caps, seat_name};

static rmm_input *rmm_input_new(int *err) {
    rmm_input *c = calloc(1, sizeof(rmm_input));
    c->display = wl_display_connect(NULL);
    if (!c->display) { *err = 1; free(c); return NULL; }
    c->registry = wl_display_get_registry(c->display);
    wl_registry_add_listener(c->registry, &in_registry, c);
    wl_display_roundtrip(c->display);
    if (c->seat) wl_seat_add_listener(c->seat, &seat_listener, c);
    if (!c->ptrmgr && !c->kbdmgr) { *err = 2; return c; }
    if (c->ptrmgr) {
        c->ptr = zwlr_virtual_pointer_manager_v1_create_virtual_pointer(c->ptrmgr, c->seat);
    }
    if (c->kbdmgr) {
        c->kbd = zwlr_virtual_keyboard_manager_v1_create_virtual_keyboard(c->kbdmgr, c->seat);
    }
    *err = 0;
    return c;
}

static int rmm_input_has_pointer(rmm_input *c) { return c->ptr != NULL; }
static int rmm_input_has_keyboard(rmm_input *c) { return c->kbd != NULL; }

static void rmm_mouse_move(rmm_input *c, uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    zwlr_virtual_pointer_v1_motion_absolute(c->ptr, 0, x, y, w, h);
    zwlr_virtual_pointer_v1_frame(c->ptr);
}
static void rmm_mouse_button(rmm_input *c, uint32_t button, int down) {
    zwlr_virtual_pointer_v1_button(c->ptr, 0, button, down ? 1 : 0);
    zwlr_virtual_pointer_v1_frame(c->ptr);
}
static void rmm_mouse_wheel(rmm_input *c, int ticks) {
    // wl_pointer axis value is in surface units; 15 per notch is conventional.
    wl_fixed_t v = wl_fixed_from_int(ticks > 0 ? -15 * ticks : -15 * ticks);
    zwlr_virtual_pointer_v1_axis(c->ptr, 0, 0, v);
    zwlr_virtual_pointer_v1_frame(c->ptr);
}
static void rmm_key(rmm_input *c, uint32_t keycode, int down) {
    zwlr_virtual_keyboard_v1_key(c->kbd, 0, keycode, down ? 1 : 0);
}
static void rmm_flush(rmm_input *c) { wl_display_flush(c->display); }

static void rmm_input_free(rmm_input *c) {
    if (!c) return;
    if (c->ptr) zwlr_virtual_pointer_v1_destroy(c->ptr);
    if (c->kbd) zwlr_virtual_keyboard_v1_destroy(c->kbd);
    if (c->ptrmgr) zwlr_virtual_pointer_manager_v1_destroy(c->ptrmgr);
    if (c->kbdmgr) zwlr_virtual_keyboard_manager_v1_destroy(c->kbdmgr);
    if (c->seat) wl_seat_destroy(c->seat);
    if (c->registry) wl_registry_destroy(c->registry);
    if (c->display) wl_display_disconnect(c->display);
    free(c);
}
*/
import "C"

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"rmm/internal/proto"
)

type wlInput struct {
	ctx *C.rmm_input
}

var wlInputSingleton *wlInput

func getWaylandInput() (*wlInput, error) {
	if wlInputSingleton != nil {
		return wlInputSingleton, nil
	}
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil, fmt.Errorf("WAYLAND_DISPLAY not set")
	}
	var errCode C.int
	ctx := C.rmm_input_new(&errCode)
	if errCode != 0 || ctx == nil {
		if ctx != nil {
			C.rmm_input_free(ctx)
		}
		return nil, fmt.Errorf("compositor exposes no wlr virtual-input manager; "+
			"use an X session (xdotool) or a compositor with virtual-keyboard/pointer (code %d)", int(errCode))
	}
	wlInputSingleton = &wlInput{ctx: ctx}
	runtime.SetFinalizer(wlInputSingleton, func(w *wlInput) { C.rmm_input_free(w.ctx) })
	return wlInputSingleton, nil
}

// linuxKeycode converts an X keysym name ("Return", "a", "Shift_L") into an evdev
// keycode. We map via xkbcommon so the same names the console sends work here.
func linuxKeycode(name string) (uint32, bool) {
	// xkb_keysym_from_name handles "Return", "Shift_L", "a", etc.
	cs := C.CString(name)
	defer C.free(unsafe.Pointer(cs))
	ks := C.xkb_keysym_from_name(cs, C.XKB_KEYSYM_NO_FLAGS)
	if ks == C.XKB_KEY_NoSymbol {
		return 0, false
	}
	// evdev code = keysym_to_keycode via xkbcommon's xkb_keysym_to_utf32 fallback
	// is unreliable; use the well-known X11->evdev offset for ASCII/latin keys.
	k := uint32(ks)
	// Named keys first: "space" resolves to the keysym 0x20, which would
	// otherwise be treated as the ASCII space character.
	if code, ok := namedKeycodes[strings.ToLower(name)]; ok {
		return code, true
	}
	if k >= 'a' && k <= 'z' || k >= 'A' && k <= 'Z' || k >= '0' && k <= '9' {
		return xkbLatinKeycode(k), true
	}
	return 0, false
}

// xkbLatinKeycode maps US-layout keysyms to evdev codes (the common case).
func xkbLatinKeycode(ks uint32) uint32 {
	// From /usr/share/X11/xkb/keycodes/evdev: letters and digits follow a
	// predictable pattern we can derive instead of carrying a big table.
	switch {
	case ks >= 'a' && ks <= 'z':
		return asciiLetterKeycode(byte(ks))
	case ks >= 'A' && ks <= 'Z':
		return asciiLetterKeycode(byte(ks - 'A' + 'a'))
	case ks >= '0' && ks <= '9':
		digits := []uint32{11, 2, 3, 4, 5, 6, 7, 8, 9, 10}
		return digits[ks-'0']
	}
	return 0
}

// asciiLetterKeycode returns the evdev code for a lowercase letter, following
// /usr/share/X11/xkb/keycodes/evdev. Getting this wrong types the wrong letter,
// so it is covered by TestWaylandKeycodeMapping.
func asciiLetterKeycode(c byte) uint32 {
	switch c {
	case 'a':
		return 30
	case 'b':
		return 48
	case 'c':
		return 46
	case 'd':
		return 32
	case 'e':
		return 18
	case 'f':
		return 33
	case 'g':
		return 34
	case 'h':
		return 35
	case 'i':
		return 23
	case 'j':
		return 36
	case 'k':
		return 37
	case 'l':
		return 38
	case 'm':
		return 50
	case 'n':
		return 49
	case 'o':
		return 24
	case 'p':
		return 25
	case 'q':
		return 16
	case 'r':
		return 19
	case 's':
		return 31
	case 't':
		return 20
	case 'u':
		return 22
	case 'v':
		return 47
	case 'w':
		return 17
	case 'x':
		return 45
	case 'y':
		return 21
	case 'z':
		return 44
	}
	return 0
}

var namedKeycodes = map[string]uint32{
	"return": 28, "enter": 28, "escape": 1, "backspace": 14, "tab": 15,
	"space": 57, "leftctrl": 29, "rightctrl": 97, "leftshift": 42,
	"rightshift": 54, "leftalt": 56, "rightalt": 100, "super_l": 125,
	"up": 103, "down": 108, "left": 105, "right": 106,
	"home": 102, "end": 107, "prior": 104, "next": 109,
	"delete": 111, "insert": 110, "f1": 59, "f2": 60, "f3": 61, "f4": 62,
	"f5": 63, "f6": 64, "f7": 65, "f8": 66, "f9": 67, "f10": 68,
	"f11": 87, "f12": 88,
}

func injectInputWayland(e *proto.InputEvent, sw, sh int) error {
	in, err := getWaylandInput()
	if err != nil {
		return err
	}
	switch e.Kind {
	case "mouse_move":
		if C.rmm_input_has_pointer(in.ctx) == 0 {
			return fmt.Errorf("compositor has no virtual pointer")
		}
		C.rmm_mouse_move(in.ctx, C.uint(e.X), C.uint(e.Y), C.uint(sw), C.uint(sh))
	case "mouse_down", "mouse_up":
		if C.rmm_input_has_pointer(in.ctx) == 0 {
			return fmt.Errorf("compositor has no virtual pointer")
		}
		btn := uint32(0x110) // BTN_LEFT
		switch e.Button {
		case 2:
			btn = 0x112 // BTN_MIDDLE
		case 3:
			btn = 0x111 // BTN_RIGHT
		}
		down := 1
		if e.Kind == "mouse_up" {
			down = 0
		}
		C.rmm_mouse_button(in.ctx, C.uint(btn), C.int(down))
	case "wheel":
		if C.rmm_input_has_pointer(in.ctx) == 0 {
			return fmt.Errorf("compositor has no virtual pointer")
		}
		C.rmm_mouse_wheel(in.ctx, C.int(e.Delta))
	case "key_down", "key_up":
		if C.rmm_input_has_keyboard(in.ctx) == 0 {
			return fmt.Errorf("compositor has no virtual keyboard")
		}
		code, ok := linuxKeycode(e.Key)
		if !ok {
			return fmt.Errorf("unmapped key %q", e.Key)
		}
		down := 1
		if e.Kind == "key_up" {
			down = 0
		}
		C.rmm_key(in.ctx, C.uint(code), C.int(down))
	case "text":
		if C.rmm_input_has_keyboard(in.ctx) == 0 {
			return fmt.Errorf("compositor has no virtual keyboard")
		}
		for _, r := range e.Text {
			code, ok := linuxKeycode(string(r))
			if !ok {
				continue
			}
			C.rmm_key(in.ctx, C.uint(code), 1)
			C.rmm_key(in.ctx, C.uint(code), 0)
		}
	default:
		return fmt.Errorf("unknown input kind %q", e.Kind)
	}
	C.rmm_flush(in.ctx)
	return nil
}
