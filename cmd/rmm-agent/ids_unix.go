//go:build !windows

package main

import "os"

// uidOf/gidOf return the process's real uid/gid on Unix.
func uidOf() int { return os.Getuid() }
func gidOf() int { return os.Getgid() }
