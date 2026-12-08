package main

// Installer + artifact delivery.
//
// The server *is* the delivery channel: one binary, one URL root, nothing extra
// to deploy behind the Cloudflare tunnel (D13). This mirrors Sliver, which
// serves implants from /dl/.
//
// Routes:
//   GET /install/<file>   installer scripts (install.sh, install.ps1) + msI/pkg
//   GET /install/manifest-<os>-<arch>.json   per-target manifest for the cradles
//   GET /dl/<file>        the agent artifacts themselves
//
// Why the manifest is rewritten per request: `url` is covered by the Ed25519
// signature the agent checks at self-update time, so it must stay stable. The
// *installer* only needs a location it can fetch right now, so it reads the
// unsigned `path` field and we join that to the Host the client actually used.
// Baking an absolute URL at release time is what previously shipped
// "http://127.0.0.1:18080/..." into dist/.

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// artifactDir is set from -artifact-dir; empty disables installer serving.
var artifactDir string

// baseURL reconstructs the externally visible scheme+host from the request.
// Behind a Cloudflare tunnel the scheme arrives as http and the real host in
// X-Forwarded-Host/Proto, so prefer those when present.
func baseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
		scheme = p
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	// Strip any port that is not meaningful externally, and keep the port when
	// a non-standard one is in use (e.g. localhost:18086 during testing).
	if host == "" {
		host = "localhost"
	}
	if i := strings.IndexByte(host, ','); i >= 0 { // X-Forwarded-Host can list many
		host = strings.TrimSpace(host[:i])
	}
	return scheme + "://" + host
}

// safeJoin resolves name under root, refusing anything that escapes it.
// Returns "" when the path is not safe.
//
// Traversal must be REJECTED, not silently normalised: path.Clean("/../x")
// yields "/x", which would quietly serve a different file than the caller
// asked for. We check the raw segments first.
func safeJoin(root, name string) string {
	if root == "" || name == "" {
		return ""
	}
	for _, seg := range strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return ""
		}
	}
	clean := path.Clean("/" + strings.ReplaceAll(name, "\\", "/"))
	full := filepath.Join(root, filepath.FromSlash(clean))
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	absFull, err := filepath.Abs(full)
	if err != nil {
		return ""
	}
	if absFull != absRoot && !strings.HasPrefix(absFull, absRoot+string(os.PathSeparator)) {
		return ""
	}
	return absFull
}

// handleInstall serves installer scripts and manifest files.
func (s *server) handleInstall(w http.ResponseWriter, r *http.Request) {
	if artifactDir == "" {
		http.Error(w, "installer delivery disabled (set -artifact-dir)", http.StatusNotFound)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/install/")
	if name == "" || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}

	// Manifests are generated per request so `url` matches the caller's Host.
	if strings.HasPrefix(name, "manifest-") && strings.HasSuffix(name, ".json") {
		s.serveManifest(w, r, name)
		return
	}

	full := safeJoin(artifactDir, name)
	if full == "" {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(full)
	if err != nil {
		// Installer scripts may live at <artifact-dir>/install/<file>.
		var alt string
		if p := safeJoin(artifactDir, filepath.Join("install", name)); p != "" {
			alt = p
		} else if p := s.findArtifact(name); p != "" {
			alt = p
		}
		if alt != "" {
			data, err = os.ReadFile(alt)
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}

	switch {
	case strings.HasSuffix(name, ".sh"):
		// Render {{BASE}}/{{VERSION}} so one template works on every host.
		body := strings.ReplaceAll(string(data), "{{BASE}}", baseURL(r))
		body = strings.ReplaceAll(body, "{{VERSION}}", s.currentVersion())
		w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
		_, _ = w.Write([]byte(body))
	case strings.HasSuffix(name, ".ps1"):
		body := strings.ReplaceAll(string(data), "{{BASE}}", baseURL(r))
		body = strings.ReplaceAll(body, "{{VERSION}}", s.currentVersion())
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(body))
	case strings.HasSuffix(name, ".msi"):
		w.Header().Set("Content-Type", "application/x-msi")
		w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(name)+`"`)
		_, _ = w.Write(data)
	case strings.HasSuffix(name, ".pkg"):
		w.Header().Set("Content-Type", "application/vnd.apple.installer+xml")
		w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(name)+`"`)
		_, _ = w.Write(data)
	default:
		http.NotFound(w, r)
		return
	}
	log.Printf("install: %s -> %s (%s)", clientIP(r), name, baseURL(r))
}

// serveManifest reads manifest-<os>-<arch>.json and rewrites `url` to point at
// this server. The sha256 is untouched, so the installer's integrity check
// still proves the bytes it downloads are the bytes that were released.
func (s *server) serveManifest(w http.ResponseWriter, r *http.Request, name string) {
	full := safeJoin(artifactDir, name)
	if full == "" {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(full)
	if err != nil {
		// Manifests live inside dist/<version>/, so search there before giving
		// up. Also accept the legacy linux-only naming manifest-<arch>.json.
		alt := strings.Replace(name, "manifest-linux-", "manifest-", 1)
		for _, cand := range []string{name, alt} {
			if p := s.findArtifact(cand); p != "" {
				if b, e := os.ReadFile(p); e == nil {
					data, err = b, nil
					break
				}
			}
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		http.Error(w, "corrupt manifest", http.StatusInternalServerError)
		return
	}
	// Prefer the unsigned relative `path`; fall back to rewriting `url` for
	// catalogs produced before `path` existed.
	target, _ := m["path"].(string)
	if target == "" {
		if u, ok := m["url"].(string); ok {
			if i := strings.Index(u, "/dl/"); i >= 0 {
				target = u[i:]
			}
		}
	}
	if target == "" {
		http.Error(w, "manifest has no path", http.StatusInternalServerError)
		return
	}
	m["url"] = baseURL(r) + target
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(m)
}

// handleDownload serves the agent artifacts referenced by the manifests.
func (s *server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if artifactDir == "" {
		http.Error(w, "artifact delivery disabled (set -artifact-dir)", http.StatusNotFound)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/dl/")
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		http.NotFound(w, r)
		return
	}
	full := safeJoin(artifactDir, name)
	if full == "" {
		http.NotFound(w, r)
		return
	}
	// Artifacts live in dist/<version>/; search the current version first, then
	// any version directory, so /dl/ does not depend on a perfectly synced dir.
	if _, err := os.Stat(full); err != nil {
		if alt := s.findArtifact(name); alt != "" {
			full = alt
		} else {
			http.NotFound(w, r)
			return
		}
	}
	f, err := os.Open(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+path.Base(name)+`"`)
	// ServeContent gives us Range support and correct Last-Modified for free.
	http.ServeContent(w, r, path.Base(name), st.ModTime(), f)
	log.Printf("download: %s -> %s (%d bytes)", clientIP(r), name, st.Size())
}

// findArtifact locates a file inside dist/<version>/ (newest version wins).
func (s *server) findArtifact(name string) string {
	entries, err := os.ReadDir(artifactDir)
	if err != nil {
		return ""
	}
	// Prefer the version the catalog advertises.
	cur := s.currentVersion()
	if cur != "" {
		if p := safeJoin(artifactDir, filepath.Join(cur, name)); p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if p := safeJoin(artifactDir, filepath.Join(e.Name(), name)); p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

func (s *server) currentVersion() string {
	if s.updates != nil {
		if v := s.updates.currentVersion(); v != "" {
			return v
		}
	}
	return ""
}

// clientIP identifies the caller for logging and rate limiting.
//
// Security note: forwarding headers are only honoured when the immediate peer
// is a trusted proxy (loopback/private). Otherwise anyone on the internet could
// send a fresh X-Forwarded-For per request and sidestep the rate limiter.
func clientIP(r *http.Request) string {
	if isTrustedProxy(r) {
		if h := r.Header.Get("CF-Connecting-IP"); h != "" {
			return strings.TrimSpace(h)
		}
		if h := r.Header.Get("X-Forwarded-For"); h != "" {
			if i := strings.IndexByte(h, ','); i >= 0 {
				return strings.TrimSpace(h[:i])
			}
			return strings.TrimSpace(h)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
