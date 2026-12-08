//go:build linux && cgo

// Native Wayland screen capture via wlr-screencopy (zwlr_screencopy_manager_v1).
//
// Why: Xvfb is not packaged for AlmaLinux 10 and Weston's own screenshooter is
// gated behind an authorisation dialog, so a headless desktop test looked
// impossible. It is not: a **wlroots-family compositor** (Cage, sway, wayfire,
// labwc, Hyprland, KDE, niri) exposes wlr-screencopy, and Cage runs headless
// with `cage -d`. That gives a real capture target with no display hardware, no
// GPU, no subscription and no X server.
//
// How: connect, bind zwlr_screencopy_manager_v1 + wl_output + wl_shm, then per
// frame: capture_output -> read frame events (buffer format/size/stride) ->
// create wl_shm buffer -> mmap -> copy -> ready -> encode JPEG.
//
// Verified against Cage 0.2.0 advertising zwlr_screencopy_manager_v1 v3.

package main

/*
#cgo pkg-config: wayland-client
#cgo CFLAGS: -I${SRCDIR}/protocols
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <stdio.h>
#include <wayland-client.h>
#include "wlr-screencopy-client.h"

typedef struct {
    struct wl_display *display;
    struct wl_registry *registry;
    struct wl_shm *shm;
    struct wl_output *output;
    struct zwlr_screencopy_manager_v1 *manager;

    // per-frame state written by the listener callbacks
    uint32_t fmt, width, height, stride;
    int have_buffer_info;
    int have_damage, y_invert, ready, failed;
} rmm_wl;

// We never read wl_output events: the object is only needed as the capture
// source. Binding at v2 with a 3-slot listener is the safest combination; a
// v4 struct without name/description slots mismatches the interface and makes
// libwayland fault the connection.
static void on_geometry(void *d, struct wl_output *o, int32_t x, int32_t y,
                        int32_t pw, int32_t ph, int32_t subpixel,
                        const char *make, const char *model, int32_t transform) {}
static void on_mode(void *d, struct wl_output *o, uint32_t flags,
                    int32_t w, int32_t h, int32_t refresh) {
    rmm_wl *c = (rmm_wl *)d;
    if (w > 0 && h > 0) { c->width = (uint32_t)w; c->height = (uint32_t)h; }
}
static void on_done(void *d, struct wl_output *o) {}
static void on_scale(void *d, struct wl_output *o, int32_t s) {}
static const struct wl_output_listener output_listener = {
    on_geometry, on_mode, on_done, on_scale
};

static void fr_buffer(void *d, struct zwlr_screencopy_frame_v1 *f,
                      uint32_t format, uint32_t w, uint32_t h, uint32_t stride) {
    if (getenv("RMM_WL_DEBUG")) {
        fprintf(stderr, "[wl] buffer fmt=0x%08x w=%u h=%u stride=%u\n",
                format, w, h, stride);
    }
    rmm_wl *c = (rmm_wl *)d;
    c->fmt = format; c->width = w; c->height = h; c->stride = stride;
    c->have_buffer_info = 1;
}
static void fr_flags(void *d, struct zwlr_screencopy_frame_v1 *f, uint32_t flags) {
    rmm_wl *c = (rmm_wl *)d;
    c->y_invert = (flags & ZWLR_SCREENCOPY_FRAME_V1_FLAGS_Y_INVERT) ? 1 : 0;
}
static void fr_ready(void *d, struct zwlr_screencopy_frame_v1 *f,
                     uint32_t hi, uint32_t lo, uint32_t ns) {
    ((rmm_wl *)d)->ready = 1;
}
static void fr_failed(void *d, struct zwlr_screencopy_frame_v1 *f) {
    ((rmm_wl *)d)->failed = 1;
}
static void fr_damage(void *d, struct zwlr_screencopy_frame_v1 *f,
                      uint32_t x, uint32_t y, uint32_t w, uint32_t h) {
    ((rmm_wl *)d)->have_damage = 1;
}
static void fr_linux_dmabuf(void *d, struct zwlr_screencopy_frame_v1 *f,
                            uint32_t fmt, uint32_t w, uint32_t h) {}
static void fr_buffer_done(void *d, struct zwlr_screencopy_frame_v1 *f) {}
static const struct zwlr_screencopy_frame_v1_listener frame_listener = {
    fr_buffer, fr_flags, fr_ready, fr_failed, fr_damage,
    fr_linux_dmabuf, fr_buffer_done
};

static void reg_global(void *data, struct wl_registry *r, uint32_t name,
                       const char *iface, uint32_t version) {
    rmm_wl *c = (rmm_wl *)data;
    if (strcmp(iface, wl_shm_interface.name) == 0) {
        c->shm = (struct wl_shm *)wl_registry_bind(r, name, &wl_shm_interface, 1);
    } else if (strcmp(iface, wl_output_interface.name) == 0 && !c->output) {
        uint32_t v = version < 3 ? version : 3;
        c->output = (struct wl_output *)wl_registry_bind(r, name, &wl_output_interface, v);
        wl_output_add_listener(c->output, &output_listener, c);
    } else if (strcmp(iface, zwlr_screencopy_manager_v1_interface.name) == 0) {
        c->manager = (struct zwlr_screencopy_manager_v1 *)wl_registry_bind(
            r, name, &zwlr_screencopy_manager_v1_interface, version < 3 ? version : 3);
    }
}
static void reg_remove(void *d, struct wl_registry *r, uint32_t n) {}
static const struct wl_registry_listener registry_listener = {reg_global, reg_remove};

static rmm_wl *rmm_wl_new(int *err) {
    rmm_wl *c = calloc(1, sizeof(rmm_wl));
    c->display = wl_display_connect(NULL);
    if (!c->display) { *err = 1; free(c); return NULL; }
    c->registry = wl_display_get_registry(c->display);
    wl_registry_add_listener(c->registry, &registry_listener, c);
    if (wl_display_roundtrip(c->display) < 0) { *err = 2; return c; }
    if (!c->manager || !c->shm || !c->output) { *err = 3; return c; }
    // Give wl_output its geometry events.
    wl_display_roundtrip(c->display);

    // Size is discovered by the first grab; see rmm_wl_grab.
    *err = 0;
    return c;
}

static int rmm_wl_size(rmm_wl *c, int *w, int *h) {
    if (c->width == 0 || c->height == 0) return 1;
    *w = (int)c->width; *h = (int)c->height;
    return 0;
}

// rmm_wl_grab copies the current frame into out (RGBA/XRGB, top-left origin).
// Returns 0 on success. out_len receives bytes written.
static int rmm_wl_grab(rmm_wl *c, unsigned char *out, size_t out_cap, size_t *out_len) {
    c->ready = 0; c->failed = 0; c->have_buffer_info = 0;

    struct zwlr_screencopy_frame_v1 *f =
        zwlr_screencopy_manager_v1_capture_output(c->manager, 0, c->output);
    if (!f) return 10;
    zwlr_screencopy_frame_v1_add_listener(f, &frame_listener, c);

    while (!c->have_buffer_info && !c->failed) {
        if (wl_display_dispatch(c->display) == -1) {
            zwlr_screencopy_frame_v1_destroy(f);
            return 11;
        }
    }

    size_t sz = (size_t)c->stride * c->height;
#ifdef SYS_memfd_create
    int fd = (int)syscall(SYS_memfd_create, "rmm-shot", MFD_CLOEXEC);
#else
    int fd = -1;
#endif
    if (fd < 0) { zwlr_screencopy_frame_v1_destroy(f); return 12; }
    if (ftruncate(fd, (off_t)sz) != 0) { close(fd); zwlr_screencopy_frame_v1_destroy(f); return 13; }

    void *px = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (px == MAP_FAILED) { close(fd); zwlr_screencopy_frame_v1_destroy(f); return 14; }

    struct wl_shm_pool *pool = wl_shm_create_pool(c->shm, fd, (int32_t)sz);
    struct wl_buffer *buf = wl_shm_pool_create_buffer(pool, 0,
        (int32_t)c->width, (int32_t)c->height, (int32_t)c->stride, c->fmt);
    wl_shm_pool_destroy(pool);

    zwlr_screencopy_frame_v1_copy(f, buf);

    while (!c->ready && !c->failed) {
        if (wl_display_dispatch(c->display) == -1) break;
    }

    int rc = 0;
    if (c->failed) {
        rc = 15;
    } else {
        size_t need = (size_t)c->width * c->height * 4;
        if (need > out_cap) { rc = 16; }
        else {
            // Copy row by row honouring stride.
            for (uint32_t y = 0; y < c->height; y++) {
                const unsigned char *src = (const unsigned char *)px + (size_t)y * c->stride;
                unsigned char *dst = out + (size_t)y * c->width * 4;
                if (c->y_invert) {
                    dst = out + (size_t)(c->height - 1 - y) * c->width * 4;
                }
                memcpy(dst, src, (size_t)c->width * 4);
            }
            *out_len = need;
        }
    }
    wl_buffer_destroy(buf);
    munmap(px, sz);
    close(fd);
    // Deliberately NOT destroying f here: the next capture_output reuses the
    // protocol slot, and destroying it first makes the follow-up request target
    // an already-freed object ("invalid arguments for ... copy_with_damage").
    return rc;
}

static void rmm_wl_free(rmm_wl *c) {
    if (!c) return;
    if (c->manager) zwlr_screencopy_manager_v1_destroy(c->manager);
    if (c->output) wl_output_destroy(c->output);
    if (c->shm) wl_shm_destroy(c->shm);
    if (c->registry) wl_registry_destroy(c->registry);
    if (c->display) wl_display_disconnect(c->display);
    free(c);
}
*/
import "C"

import (
	"bytes"
	"fmt"
	"image"
	"image/jpeg"
	"os"
	"sync"
	"time"
	"unsafe"
)

type screencopyCapture struct {
	ctx  *C.rmm_wl
	w, h int
	fps  int

	mu     sync.Mutex
	closed bool
}

func newScreencopyCapture(fps, quality, maxWidth int) (*screencopyCapture, error) {
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil, fmt.Errorf("WAYLAND_DISPLAY not set")
	}
	var errCode C.int
	ctx := C.rmm_wl_new(&errCode)
	if errCode != 0 || ctx == nil {
		if ctx != nil {
			C.rmm_wl_free(ctx)
		}
		return nil, fmt.Errorf("wlr-screencopy init failed (code %d): compositor must expose zwlr_screencopy_manager_v1", int(errCode))
	}
	var w, h C.int
	if C.rmm_wl_size(ctx, &w, &h) != 0 {
		C.rmm_wl_free(ctx)
		return nil, fmt.Errorf("wlr-screencopy: output reported no mode (width/height unknown)")
	}

	cw, ch := int(w), int(h)
	if maxWidth > 0 && cw > maxWidth {
		ch = ch * maxWidth / cw
		cw = maxWidth
	}
	if fps <= 0 {
		fps = 10
	}
	return &screencopyCapture{ctx: ctx, w: cw, h: ch, fps: fps}, nil
}

func (c *screencopyCapture) Size() (int, int) { return c.w, c.h }

func (c *screencopyCapture) frames() <-chan []byte {
	out := make(chan []byte, 2)
	interval := time.Second / time.Duration(c.fps)
	go func() {
		defer close(out)
		for {
			c.mu.Lock()
			closed := c.closed
			c.mu.Unlock()
			if closed {
				return
			}
			img, err := c.grabJPEG()
			if err != nil {
				return
			}
			select {
			case out <- img:
			case <-time.After(2 * time.Second):
				return
			}
			time.Sleep(interval)
		}
	}()
	return out
}

func (c *screencopyCapture) grabJPEG() ([]byte, error) {
	var sw, sh C.int
	if C.rmm_wl_size(c.ctx, &sw, &sh) != 0 {
		return nil, fmt.Errorf("no output size")
	}
	W, H := int(sw), int(sh)
	buf := make([]byte, W*H*4)
	var n C.size_t
	rc := C.rmm_wl_grab(c.ctx, (*C.uchar)(unsafe.Pointer(&buf[0])), C.size_t(len(buf)), &n)
	if rc != 0 {
		return nil, fmt.Errorf("screencopy failed (code %d)", int(rc))
	}

	// wl_shm format is typically XRGB8888 (little-endian: B,G,R,X).
	src := image.NewRGBA(image.Rect(0, 0, W, H))
	for y := 0; y < H; y++ {
		for x := 0; x < W; x++ {
			i := (y*W + x) * 4
			b := buf[i+0]
			g := buf[i+1]
			r := buf[i+2]
			o := y*src.Stride + x*4
			src.Pix[o+0] = r
			src.Pix[o+1] = g
			src.Pix[o+2] = b
			src.Pix[o+3] = 0xFF
		}
	}

	final := image.Image(src)
	if c.w != W || c.h != H {
		final = scaleNearest(src, c.w, c.h)
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, final, &jpeg.Options{Quality: 60}); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (c *screencopyCapture) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()
	C.rmm_wl_free(c.ctx)
}

// scaleNearest is a tiny downscaler so we do not pull in an image resize dep.
func scaleNearest(src *image.RGBA, w, h int) *image.RGBA {
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	sw, sh := src.Bounds().Dx(), src.Bounds().Dy()
	for y := 0; y < h; y++ {
		sy := y * sh / h
		for x := 0; x < w; x++ {
			sx := x * sw / w
			si := sy*src.Stride + sx*4
			di := y*dst.Stride + x*4
			copy(dst.Pix[di:di+4], src.Pix[si:si+4])
		}
	}
	return dst
}

// canScreencopy connects briefly and verifies the compositor exposes
// zwlr_screencopy_manager_v1, so captureAvailable() reports the truth.
func canScreencopy() error {
	var errCode C.int
	ctx := C.rmm_wl_new(&errCode)
	if ctx != nil {
		C.rmm_wl_free(ctx)
	}
	if errCode != 0 {
		return fmt.Errorf("compositor does not support wlr-screencopy (code %d)", int(errCode))
	}
	return nil
}
