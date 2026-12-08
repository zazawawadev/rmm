//go:build windows

package main

// Windows has no POSIX uid/gid; report -1 so the field is present but honest.
func uidOf() int { return -1 }
func gidOf() int { return -1 }
