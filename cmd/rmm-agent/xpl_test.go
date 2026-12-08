package main

import (
	"encoding/json"
	"testing"
)

func TestHasEnvVar(t *testing.T) {
	env := []string{"FOO=bar", "BAZ=qux"}
	if !hasEnvVar(env, "FOO") {
		t.Errorf("expected FOO to be found")
	}
	if !hasEnvVar(env, "BAZ") {
		t.Errorf("expected BAZ to be found")
	}
	if hasEnvVar(env, "MISSING") {
		t.Errorf("expected MISSING to not be found")
	}
	if hasEnvVar(nil, "FOO") {
		t.Errorf("expected nil env to return false")
	}
}

func TestMemfilePayloadJSON(t *testing.T) {
	p := memfilePayload{Action: "write", Name: "test", ContentB64: "aGVsbG8=", Path: "/tmp/test"}
	b, _ := json.Marshal(p)
	var got memfilePayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Action != "write" || got.Name != "test" || got.ContentB64 != "aGVsbG8=" || got.Path != "/tmp/test" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestKerberosPayloadJSON(t *testing.T) {
	p := kerberosPayload{Action: "klist", File: "/tmp/ccache"}
	b, _ := json.Marshal(p)
	var got kerberosPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Action != "klist" || got.File != "/tmp/ccache" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestExecuteAssemblyPayloadJSON(t *testing.T) {
	p := executeAssemblyPayload{Path: "/bin/ls", Args: []string{"-la"}}
	b, _ := json.Marshal(p)
	var got executeAssemblyPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Path != "/bin/ls" || len(got.Args) != 1 || got.Args[0] != "-la" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestImpersonatePayloadJSON(t *testing.T) {
	p := impersonatePayload{User: "root", Pid: 123, Cmd: "bash", Args: []string{"-c", "echo hi"}}
	b, _ := json.Marshal(p)
	var got impersonatePayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.User != "root" || got.Pid != 123 || got.Cmd != "bash" || len(got.Args) != 2 {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestBackdoorPayloadJSON(t *testing.T) {
	p := backdoorPayload{Action: "install", Name: "rmm-agent", Exe: "/usr/bin/rmm-agent"}
	b, _ := json.Marshal(p)
	var got backdoorPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Action != "install" || got.Name != "rmm-agent" || got.Exe != "/usr/bin/rmm-agent" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestSideloadPayloadJSON(t *testing.T) {
	p := sideloadPayload{Dir: "/tmp", LibName: "evil.so", ContentB64: "abc", SourcePath: "/src", Target: "/tgt", TargetArgs: []string{"a"}, Preload: true}
	b, _ := json.Marshal(p)
	var got sideloadPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Dir != "/tmp" || got.LibName != "evil.so" || !got.Preload || len(got.TargetArgs) != 1 {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestWgPayloadJSON(t *testing.T) {
	p := wgPayload{Action: "up", Iface: "wg0", ConfigB64: "cfg", ConfigPath: "/etc/wireguard/wg0.conf"}
	b, _ := json.Marshal(p)
	var got wgPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Action != "up" || got.Iface != "wg0" || got.ConfigB64 != "cfg" || got.ConfigPath != "/etc/wireguard/wg0.conf" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestPivotPayloadJSON(t *testing.T) {
	p := pivotPayload{Action: "start", Listen: "0.0.0.0:0", Target: "10.0.0.1:443"}
	b, _ := json.Marshal(p)
	var got pivotPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Action != "start" || got.Listen != "0.0.0.0:0" || got.Target != "10.0.0.1:443" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestInjectPayloadJSON(t *testing.T) {
	p := injectPayload{Pid: 123, ShellcodeB64: "abc", ShellcodePath: "/tmp/sc"}
	b, _ := json.Marshal(p)
	var got injectPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Pid != 123 || got.ShellcodeB64 != "abc" || got.ShellcodePath != "/tmp/sc" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestShellcodePayloadJSON(t *testing.T) {
	p := shellcodePayload{ContentB64: "xyz", Path: "/tmp/sc", Args: []string{"a"}, Wait: true}
	b, _ := json.Marshal(p)
	var got shellcodePayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.ContentB64 != "xyz" || got.Path != "/tmp/sc" || !got.Wait || len(got.Args) != 1 {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestProcdumpPayloadJSON(t *testing.T) {
	p := procdumpPayload{Pid: 456, Path: "/tmp/dump.bin", MaxMB: 128}
	b, _ := json.Marshal(p)
	var got procdumpPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Pid != 456 || got.Path != "/tmp/dump.bin" || got.MaxMB != 128 {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestRegistryPayloadJSON(t *testing.T) {
	p := registryPayload{Action: "set", Root: "HKLM", Key: "Software\\Test", Name: "Val", Value: "data", Type: "SZ"}
	b, _ := json.Marshal(p)
	var got registryPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Action != "set" || got.Root != "HKLM" || got.Key != "Software\\Test" || got.Type != "SZ" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestMigratePayloadJSON(t *testing.T) {
	p := migratePayload{StatePath: "/var/lib/rmm/state", Server: "https://srv:8443"}
	b, _ := json.Marshal(p)
	var got migratePayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.StatePath != "/var/lib/rmm/state" || got.Server != "https://srv:8443" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestTokenStealPayloadJSON(t *testing.T) {
	p := tokenStealPayload{Pid: 789}
	b, _ := json.Marshal(p)
	var got tokenStealPayload
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Pid != 789 {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}
