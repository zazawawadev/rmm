package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// TestRowTemplateExposesEveryPrimitive proves the fleet row UI actually ships a
// control for every exploitation primitive the agent and server support. A
// missing button is a silent parity gap: the API works but an operator cannot
// reach it from the console.
func TestRowTemplateExposesEveryPrimitive(t *testing.T) {
	rows := []fleetRow{{
		ID: "agent-1", Hostname: "host", Display: "host",
		OSArch: "linux/amd64", Online: true,
	}}
	var buf bytes.Buffer
	if err := fleetTmpl.Execute(&buf, rows); err != nil {
		t.Fatalf("execute rows template: %v", err)
	}
	html := buf.String()

	// Each primitive must be reachable from the row UI. The value is the
	// wire kind; the button may call any helper as long as the kind is sent.
	want := []string{
		// core
		"exec", "ls", "file_get", "file_put", "proc_list", "service",
		"ifconfig", "netstat", "screenshot", "reboot", "whoami", "env",
		"mount", "cat", "head", "tail", "cd", "pwd", "cp", "mv", "mkdir",
		"rm", "chmod", "grep",
		// post-exploitation
		"token_steal", "impersonate", "psexec", "procdump", "inject",
		"shellcode", "kerberos", "execute_assembly", "backdoor", "sideload",
		"registry", "memfile", "pivot", "wg_portfwd", "migrate",
	}
	for _, kind := range want {
		if !strings.Contains(html, kind) {
			t.Errorf("row UI has no control for kind %q", kind)
		}
	}

	// spot-check that the exploitation helpers are wired to buttons
	for _, fn := range []string{
		"pidPrompt", "impersonatePrompt", "injectPrompt", "shellcodePrompt",
		"kerberosPrompt", "asmPrompt", "backdoorPrompt", "sideloadPrompt",
		"registryPrompt", "memfilePrompt", "pivotPrompt", "wgPrompt",
		"confirmKind",
	} {
		if !strings.Contains(html, fn+"(") {
			t.Errorf("row UI does not call %s()", fn)
		}
	}
}

// TestPageTemplateDefinesAllPromptHelpers ensures every helper referenced from
// a button actually exists in the page script. A typo here would surface only
// at click time as an undefined-function error.
func TestPageTemplateDefinesAllPromptHelpers(t *testing.T) {
	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, struct {
		Rows       []fleetRow
		Offline    []string
		AlertMin   int
		AgentCount int
	}{AgentCount: 0}); err != nil {
		t.Fatalf("execute page template: %v", err)
	}
	page := buf.String()

	// Collect every function the row markup calls, then require a definition.
	helpers := []string{
		"act", "actKind", "fsPrompt", "twoPathPrompt", "rmPrompt",
		"chmodPrompt", "grepPrompt", "shellStart", "desktopStart", "tunnel",
		"portfwd", "rename", "history", "confirmKind", "pidPrompt",
		"impersonatePrompt", "injectPrompt", "shellcodePrompt",
		"kerberosPrompt", "asmPrompt", "backdoorPrompt", "sideloadPrompt",
		"registryPrompt", "memfilePrompt", "pivotPrompt", "wgPrompt",
	}
	for _, fn := range helpers {
		if !strings.Contains(page, "function "+fn+"(") {
			t.Errorf("helper %s() is called from the UI but never defined", fn)
		}
	}
}

// TestServerHandlesEveryPrimitiveKind guards the other half of the wiring: the
// console action endpoint must have a case (possibly grouped) for each kind the
// agent dispatches, otherwise the request 400s with "unknown kind".
func TestServerHandlesEveryPrimitiveKind(t *testing.T) {
	kinds := []string{
		"inject", "shellcode", "impersonate", "psexec", "kerberos",
		"execute_assembly", "backdoor", "sideload", "wg_portfwd", "pivot",
		"procdump", "registry", "migrate", "memfile", "token_steal",
	}
	src, err := os.ReadFile("console.go")
	if err != nil {
		t.Fatalf("read console.go: %v", err)
	}
	for _, k := range kinds {
		if !bytes.Contains(src, []byte(`"`+k+`"`)) {
			t.Errorf("handleAction has no case for kind %q", k)
		}
	}
}
