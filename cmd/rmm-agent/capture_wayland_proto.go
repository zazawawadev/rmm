//go:build linux && cgo

// Compiles the wayland-scanner generated protocol implementations into the agent.
// Regenerate after changing a protocol XML:
//
//	wayland-scanner private-code <proto>.xml <proto>-protocol.c
//	wayland-scanner client-header <proto>.xml <proto>-client.h

package main

/*
#cgo CFLAGS: -I${SRCDIR}/protocols
#cgo pkg-config: xkbcommon
#include "wlr-screencopy-protocol.c"
#include "wlr-virtual-pointer-unstable-v1-protocol.c"
#include "wlr-virtual-keyboard-unstable-v1-protocol.c"
*/
import "C"
