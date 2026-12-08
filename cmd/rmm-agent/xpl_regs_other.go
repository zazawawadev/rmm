//go:build linux && !amd64 && !arm64

package main

import "golang.org/x/sys/unix"

// Other linux architectures: the register layout differs again and ptrace
// injection is not implemented for them. These accessors exist only so the
// package compiles; injectShellcode rejects these arches before they are used.

func regPC(r unix.PtraceRegs) uint64      { return 0 }
func regSP(r unix.PtraceRegs) uint64      { return 0 }
func setRegPC(r *unix.PtraceRegs, v uint64) {}
func setRegSP(r *unix.PtraceRegs, v uint64) {}
