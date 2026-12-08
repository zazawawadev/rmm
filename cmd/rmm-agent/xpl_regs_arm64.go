//go:build linux && arm64

package main

import "golang.org/x/sys/unix"

// arm64 register accessors. See xpl_regs_amd64.go for why these are split.

func regPC(r unix.PtraceRegs) uint64      { return r.Pc }
func regSP(r unix.PtraceRegs) uint64      { return r.Sp }
func setRegPC(r *unix.PtraceRegs, v uint64) { r.Pc = v }
func setRegSP(r *unix.PtraceRegs, v uint64) { r.Sp = v }
