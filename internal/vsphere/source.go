package vsphere

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // vCenter 6.7 takes source certificate thumbprints as SHA-1
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// headBytes is how much of an OVA the probe reads: the OVF descriptor and
// manifest come first in Corelight images (about 12 KB together).
const headBytes = 128 << 10

// Probe is what an image download URL reveals without downloading the
// image: size, checksum, expiry, version, and the OVF and manifest from
// the start of the OVA.
type Probe struct {
	FileName string `json:"file_name"`
	Version  string `json:"version,omitempty"`
	Size     int64  `json:"size_bytes"`
	// SHA256 is the whole OVA's SHA-256 if the server publishes it
	// (Corelight Cloud: x-amz-meta-sha256).
	SHA256 string `json:"sha256,omitempty"`
	// Expires is when a signed URL stops working.
	Expires  *time.Time        `json:"expires,omitempty"`
	OVFName  string            `json:"ovf_file,omitempty"`
	OVF      *OVF              `json:"ovf,omitempty"`
	Manifest map[string]Digest `json:"manifest,omitempty"`
	// ManifestOK says the OVF read from the URL matches its manifest entry.
	ManifestOK bool `json:"ovf_matches_manifest"`
	// SourceThumbprintSHA1 is the download server's certificate thumbprint
	// in the form vCenter's pull wants.
	SourceThumbprintSHA1 string `json:"-"`
	// URLFingerprint identifies the URL without revealing it.
	URLFingerprint string `json:"url_fingerprint"`
}

// SanitizeURL is a URL with its query string (the signature) removed,
// safe to show.
func SanitizeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "[image URL]"
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return u.String()
}

// Scrub removes every copy of raw (and its escaped forms) from s, so
// errors from HTTP clients and vCenter never echo a signed URL.
func Scrub(s, raw string) string {
	if raw == "" {
		return sigParam.ReplaceAllString(s, "$1=[REDACTED]")
	}
	safe := SanitizeURL(raw) + "?[signature removed]"
	// The URL as is, query-escaped, HTML-escaped and JSON-escaped (vCenter
	// echoes it in JSON, where encoding/json escapes the ampersands).
	for _, v := range []string{raw, url.QueryEscape(raw), html(raw), jsonEscaped(raw)} {
		if v != "" {
			s = strings.ReplaceAll(s, v, safe)
		}
	}
	return sigParam.ReplaceAllString(s, "$1=[REDACTED]")
}

var sigParam = regexp.MustCompile(`(?i)(Signature|Key-Pair-Id|X-Amz-Signature|X-Amz-Credential|sig|token)=[^&\s"']+`)

func html(s string) string { return strings.ReplaceAll(s, "&", "&amp;") }

func jsonEscaped(s string) string {
	b, _ := json.Marshal(s)
	return strings.Trim(string(b), `"`)
}

// CheckImageURL validates a download URL before any request is made.
func CheckImageURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("the stored image URL is not a URL")
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("the stored image URL must start with https://")
	}
	if !strings.HasSuffix(strings.ToLower(u.Path), ".ova") {
		return nil, fmt.Errorf("the stored image URL must point to an .ova file (got %s)", path.Base(u.Path))
	}
	return u, nil
}

// ProbeURL reads the start of the OVA at raw. hc may be nil.
func ProbeURL(ctx context.Context, hc *http.Client, raw string) (*Probe, error) {
	u, err := CheckImageURL(raw)
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	sum := sha256.Sum256([]byte(raw))
	p := &Probe{FileName: path.Base(u.Path), URLFingerprint: hex.EncodeToString(sum[:])[:12]}
	p.Version = VersionFromName(p.FileName)
	if exp := u.Query().Get("Expires"); exp != "" {
		if n, err := strconv.ParseInt(exp, 10, 64); err == nil {
			t := time.Unix(n, 0).UTC()
			p.Expires = &t
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errors.New("cannot build a request for the image URL")
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", headBytes-1))
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("fetching the image URL: %s", Scrub(err.Error(), raw))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusPartialContent:
		cr := resp.Header.Get("Content-Range") // bytes 0-131071/17851542016
		if i := strings.LastIndex(cr, "/"); i >= 0 {
			p.Size, _ = strconv.ParseInt(cr[i+1:], 10, 64)
		}
	case http.StatusOK:
		p.Size = resp.ContentLength
	case http.StatusForbidden:
		if p.Expires != nil && time.Now().After(*p.Expires) {
			return nil, fmt.Errorf("the image URL expired at %s; get a new download link from Corelight Cloud", p.Expires.Format(time.RFC3339))
		}
		return nil, errors.New("the image URL was refused (HTTP 403): the link may have expired or been copied incompletely; get a new one from Corelight Cloud")
	default:
		return nil, fmt.Errorf("the image URL returned HTTP %d", resp.StatusCode)
	}
	if v := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Amz-Meta-Sha256"))); len(v) == 64 {
		p.SHA256 = v
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		s := sha1.Sum(resp.TLS.PeerCertificates[0].Raw) //nolint:gosec // thumbprint format vCenter expects
		p.SourceThumbprintSHA1 = colonHex(hex.EncodeToString(s[:]))
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, headBytes))
	if err != nil {
		return nil, fmt.Errorf("reading the image: %s", Scrub(err.Error(), raw))
	}
	if err := p.readHead(head); err != nil {
		return nil, err
	}
	return p, nil
}

// readHead finds the OVF descriptor and manifest at the start of an OVA
// (a tar archive). The archive is cut off, so reading stops at the first
// entry that does not fit.
func (p *Probe) readHead(head []byte) error {
	tr := tar.NewReader(bytes.NewReader(head))
	var ovf []byte
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		name := path.Base(h.Name)
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".ovf") && !strings.HasSuffix(lower, ".mf") {
			break // disks follow; they are not needed
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			break
		}
		if strings.HasSuffix(lower, ".ovf") {
			ovf, p.OVFName = b, name
		} else {
			p.Manifest = ParseManifest(b)
		}
	}
	if ovf == nil {
		return errors.New("the image URL does not start with an OVF descriptor: it is not a Corelight OVA, or the download is incomplete")
	}
	o, err := ParseOVF(ovf)
	if err != nil {
		return err
	}
	p.OVF = o
	if d, ok := p.Manifest[p.OVFName]; ok && d.Algorithm == "SHA256" {
		s := sha256.Sum256(ovf)
		p.ManifestOK = hex.EncodeToString(s[:]) == d.Hex
	}
	if p.Version == "" {
		p.Version = VersionFromName(p.OVFName)
	}
	return nil
}
