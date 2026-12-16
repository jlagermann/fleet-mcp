// Package vsphere deploys Corelight virtual sensors on VMware vSphere:
// it lists sensor images in content libraries, imports images from
// Corelight Cloud download URLs, and (later) deploys them.
//
// vCenters come from vsphere.json in fleet-mcp's data directory. Each
// entry's password is a host-scoped secret (vsphere-password) the user
// types at a hidden prompt; it is never in the file or the chat.
package vsphere

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// Endpoint is one vCenter (or standalone ESXi host).
type Endpoint struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Username string `json:"username"`
	// Library is the content library used when a tool names none.
	Library string `json:"library,omitempty"`
	// CertSHA256 pins the server certificate (hex, colons optional) when
	// it is not signed by a CA this machine trusts.
	CertSHA256         string `json:"cert_sha256,omitempty"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	// ReadOnly makes the write tools refuse this vCenter.
	ReadOnly bool `json:"read_only,omitempty"`
	// Default marks the vCenter used when a tool names none.
	Default bool `json:"default,omitempty"`
}

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)

// Validate checks an entry.
func (e *Endpoint) Validate() error {
	switch {
	case !namePattern.MatchString(e.Name):
		return fmt.Errorf("vsphere name %q: use letters, digits, . _ : -", e.Name)
	case e.Username == "":
		return fmt.Errorf("vsphere %s: username is required", e.Name)
	}
	if _, err := e.baseURL(); err != nil {
		return fmt.Errorf("vsphere %s: %w", e.Name, err)
	}
	if e.CertSHA256 != "" {
		if _, err := normalizeSHA256(e.CertSHA256); err != nil {
			return fmt.Errorf("vsphere %s: cert_sha256: %w", e.Name, err)
		}
	}
	return nil
}

// baseURL parses URL; a bare host name becomes https://host.
func (e *Endpoint) baseURL() (*url.URL, error) {
	raw := strings.TrimSpace(e.URL)
	if raw == "" {
		return nil, errors.New("url is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url: %w", err)
	}
	if u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("url %q: use https://<vcenter host>", e.URL)
	}
	if u.User != nil {
		return nil, errors.New("url must not contain credentials")
	}
	return u, nil
}

// Host is the vCenter's host name: the key of its vsphere-password secret.
func (e *Endpoint) Host() string {
	u, err := e.baseURL()
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

var hexOnly = regexp.MustCompile(`^[0-9a-f]{64}$`)

// normalizeSHA256 returns a certificate fingerprint as 64 lower-case hex
// characters.
func normalizeSHA256(s string) (string, error) {
	h := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
	if !hexOnly.MatchString(h) {
		return "", errors.New("want a SHA-256 fingerprint: 64 hex characters, colons optional")
	}
	return h, nil
}

// colonHex formats a hex fingerprint the way govmomi compares them
// (upper case, colon separated).
func colonHex(h string) string {
	h = strings.ToUpper(h)
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// Registry reads vsphere.json. The file is read on every lookup, so edits
// take effect without restarting the server.
type Registry struct {
	path string
}

// NewRegistry returns a registry for the file at path (it may not exist).
func NewRegistry(path string) *Registry { return &Registry{path: path} }

// Path is the vsphere.json path.
func (r *Registry) Path() string { return r.path }

// List returns the configured endpoints.
func (r *Registry) List() ([]Endpoint, error) {
	if r == nil || r.path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var eps []Endpoint
	if err := json.Unmarshal(b, &eps); err != nil {
		return nil, fmt.Errorf("%s: %w (want a JSON array of {name, url, username, library, cert_sha256})", r.path, err)
	}
	seen := map[string]bool{}
	for i := range eps {
		if err := eps[i].Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", r.path, err)
		}
		k := strings.ToLower(eps[i].Name)
		if seen[k] {
			return nil, fmt.Errorf("%s: vsphere name %q is used twice", r.path, eps[i].Name)
		}
		seen[k] = true
	}
	return eps, nil
}

// Get returns the endpoint called name, or the default one when name is
// empty: the entry marked default, or the only entry.
func (r *Registry) Get(name string) (Endpoint, error) {
	eps, err := r.List()
	if err != nil {
		return Endpoint{}, err
	}
	if len(eps) == 0 {
		return Endpoint{}, fmt.Errorf("no vCenter is configured: add one to %s, e.g. [{\"name\": \"lab\", \"url\": \"https://vcenter.example.com\", \"username\": \"svc-fleet-mcp@vsphere.local\", \"library\": \"Corelight\"}], then store its password with fleet-mcp secret set vsphere-password -host <vcenter host>", r.Path())
	}
	if name == "" {
		var def []Endpoint
		for _, e := range eps {
			if e.Default {
				def = append(def, e)
			}
		}
		switch {
		case len(def) == 1:
			return def[0], nil
		case len(eps) == 1:
			return eps[0], nil
		}
		return Endpoint{}, fmt.Errorf("several vCenters are configured; name one with vsphere (%s)", names(eps))
	}
	for _, e := range eps {
		if strings.EqualFold(e.Name, name) {
			return e, nil
		}
	}
	return Endpoint{}, fmt.Errorf("unknown vsphere %q; known: %s", name, names(eps))
}

func names(eps []Endpoint) string {
	var n []string
	for _, e := range eps {
		n = append(n, e.Name)
	}
	return strings.Join(n, ", ")
}
