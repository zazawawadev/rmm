package main

// Update catalog: which artifacts exist per os/arch, and the current published
// version. The agent sends its os/arch/version; we return the manifest for that
// platform if a newer version exists.
//
// The catalog itself can come from a JSON file (-updates) so publishing a
// release is "upload binary + edit JSON", and the signing key stays on the
// operator's machine (or in an env var), never on a shared build box.

import (
	"encoding/json"
	"os"
	"sync"

	"rmm/internal/proto"
)

type updateCatalog struct {
	mu      sync.RWMutex
	byKey   map[string]proto.UpdateManifest // "os/arch" -> newest manifest
	current string                          // newest version string
}

func newUpdateCatalog() *updateCatalog {
	return &updateCatalog{byKey: map[string]proto.UpdateManifest{}}
}

// load replaces the catalog from a JSON file shaped:
//
//	{"current":"0.2.0","artifacts":[
//	  {"os":"linux","arch":"amd64","version":"0.2.0",
//	   "sha256":"…","url":"https://…/rmm-agent-linux-amd64"}]}
func (c *updateCatalog) load(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc struct {
		Current   string                 `json:"current"`
		Artifacts []proto.UpdateManifest `json:"artifacts"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byKey = map[string]proto.UpdateManifest{}
	for _, a := range doc.Artifacts {
		c.byKey[a.OS+"/"+a.Arch] = a
	}
	c.current = doc.Current
	return nil
}

// lookup returns the manifest for os/arch when currentVersion is outdated.
func (c *updateCatalog) lookup(osName, arch, currentVersion string) (proto.UpdateManifest, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	m, ok := c.byKey[osName+"/"+arch]
	if !ok {
		return proto.UpdateManifest{}, false
	}
	if m.Version == "" || m.Version == currentVersion {
		return proto.UpdateManifest{}, false
	}
	return m, true
}

// set is used by tests and a future admin publish endpoint.
func (c *updateCatalog) set(m proto.UpdateManifest) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.byKey[m.OS+"/"+m.Arch] = m
	c.current = m.Version
}

// currentVersion reports the newest released version, or "" when the catalog
// has never been loaded. Installer delivery uses it to pick dist/<version>/.
func (c *updateCatalog) currentVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.current
}
