//go:build linux && amd64

package main

import "golang.org/x/sys/unix"

// amd64 register accessors. PtraceRegs field names differ per architecture:
// amd64 uses Rip/Rsp, arm64 uses Pc/Sp. Keeping these in per-arch files is what
// lets the agent cross-compile for linux/arm64 at all.

func regPC(r unix.PtraceRegs) uint64  { return r.Rip }
func regSP(r unix.PtraceRegs) uint64  { return r.Rsp }
func setRegPC(r *unix.PtraceRegs, v uint64) { r.Rip = v }
func setRegSP(r *unix.PtraceRegs, v uint64) { r.Rsp = v }
