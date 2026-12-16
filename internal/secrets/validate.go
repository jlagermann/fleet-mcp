package secrets

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// CertSummary describes a certificate without exposing its key.
type CertSummary struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	IPAddresses  []string  `json:"ip_addresses,omitempty"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	DaysLeft     int       `json:"days_left"`
	SHA256       string    `json:"sha256"`
	HasKey       bool      `json:"has_private_key"`
	KeyMatches   bool      `json:"key_matches_certificate"`
	Certificates int       `json:"certificates_in_file"`
}

// InspectPEM summarizes the first certificate in b and checks for a
// matching private key.
func InspectPEM(b []byte) (*CertSummary, error) {
	var certs []*x509.Certificate
	hasKey := false
	rest := b
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		switch {
		case blk.Type == "CERTIFICATE":
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parsing certificate: %w", err)
			}
			certs = append(certs, c)
		case strings.HasSuffix(blk.Type, "PRIVATE KEY"):
			if strings.Contains(blk.Type, "ENCRYPTED") {
				return nil, errors.New("the private key is encrypted; Fleet Manager needs an unencrypted key")
			}
			hasKey = true
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificate found")
	}
	c := certs[0]
	sum := sha256.Sum256(c.Raw)
	s := &CertSummary{
		Subject: c.Subject.String(), Issuer: c.Issuer.String(), DNSNames: c.DNSNames,
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
		DaysLeft:     int(time.Until(c.NotAfter).Hours() / 24),
		SHA256:       hex.EncodeToString(sum[:]),
		HasKey:       hasKey,
		Certificates: len(certs),
	}
	for _, ip := range c.IPAddresses {
		s.IPAddresses = append(s.IPAddresses, ip.String())
	}
	if hasKey {
		_, err := tls.X509KeyPair(b, b)
		s.KeyMatches = err == nil
	}
	return s, nil
}

// ValidateTLSCert checks a web certificate: certificate, matching unencrypted
// key, valid now.
func ValidateTLSCert(b []byte) (*CertSummary, error) {
	s, err := InspectPEM(b)
	if err != nil {
		return nil, err
	}
	switch {
	case !s.HasKey:
		return s, errors.New("the file has no private key; put the certificate, its chain and the unencrypted key in one .pem")
	case !s.KeyMatches:
		return s, errors.New("the private key does not match the certificate")
	case time.Now().After(s.NotAfter):
		return s, fmt.Errorf("the certificate expired on %s", s.NotAfter.Format("2006-01-02"))
	case time.Now().Before(s.NotBefore):
		return s, fmt.Errorf("the certificate is not valid until %s", s.NotBefore.Format("2006-01-02"))
	}
	return s, nil
}

// ValidateIdentityCert checks a Fleet Manager product identity certificate.
func ValidateIdentityCert(b []byte) (*CertSummary, error) {
	s, err := InspectPEM(b)
	if err != nil {
		return nil, err
	}
	switch {
	case !s.HasKey:
		return s, errors.New("the file has no private key; the product identity certificate (.pem) from Corelight contains both")
	case !s.KeyMatches:
		return s, errors.New("the private key does not match the certificate")
	case time.Now().After(s.NotAfter):
		return s, fmt.Errorf("the certificate expired on %s", s.NotAfter.Format("2006-01-02"))
	}
	return s, nil
}

var repoToken = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)

// ValidateRepoToken checks the shape of a package repository token.
func ValidateRepoToken(t string) error {
	if !repoToken.MatchString(t) {
		return fmt.Errorf("not a valid repository token (expected 16-128 letters and digits; got %s)", DescribeChars(t))
	}
	return nil
}

// Clean removes what terminals and copy-paste commonly add around a typed
// or pasted secret: bracketed-paste markers, surrounding whitespace and
// matching quotes.
func Clean(s string) string {
	s = strings.ReplaceAll(s, "\x1b[200~", "")
	s = strings.ReplaceAll(s, "\x1b[201~", "")
	s = strings.TrimSpace(s)
	for len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

// DescribeChars summarizes a secret's shape for error messages without
// revealing it: its length and the kinds of characters other than letters
// and digits.
func DescribeChars(s string) string {
	var kinds []string
	seen := map[string]bool{}
	note := func(k string) {
		if !seen[k] {
			seen[k] = true
			kinds = append(kinds, k)
		}
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == ' ' || r == '\t':
			note("spaces")
		case r == '\x1b':
			note("terminal escape codes")
		case r < ' ' || r == 0x7f:
			note("control characters")
		case r == '"' || r == '\'':
			note("quotes")
		case r > 0x7f:
			note("non-ASCII characters")
		default:
			note("punctuation")
		}
	}
	d := fmt.Sprintf("%d characters", len([]rune(s)))
	if len(kinds) > 0 {
		d += " including " + strings.Join(kinds, ", ")
	}
	return d
}

// ValidateCommunityString applies the documented rules: at least one
// character and no quote characters. Whitespace and control characters are
// also refused.
func ValidateCommunityString(s string) error {
	if s == "" {
		return errors.New("the community string must not be empty")
	}
	for _, r := range s {
		if r == '"' || r == '\'' || r <= ' ' || r == 0x7f {
			return errors.New("the community string must not contain quotes, spaces or control characters")
		}
	}
	return nil
}

// ValidateImageURL checks a sensor image download URL: https, ending in
// .ova. Copying a signed link from a browser sometimes cuts it short, so
// the error says what was wrong without repeating the link.
func ValidateImageURL(s string) error {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return errors.New("not a URL")
	case u.Scheme != "https" || u.Host == "":
		return errors.New("the URL must start with https://")
	case !strings.HasSuffix(strings.ToLower(u.Path), ".ova"):
		return errors.New("the URL must point to an .ova file (copy the vSphere image link from Corelight Cloud)")
	}
	return nil
}

// Validate checks a value before it is stored.
func Validate(name string, b []byte) (any, error) {
	switch name {
	case IdentityCert:
		return ValidateIdentityCert(b)
	case RepoToken:
		return nil, ValidateRepoToken(strings.TrimSpace(string(b)))
	case CommunityString:
		return nil, ValidateCommunityString(strings.TrimSpace(string(b)))
	case TLSCert:
		return ValidateTLSCert(b)
	case SensorLicense:
		if len(strings.TrimSpace(string(b))) == 0 {
			return nil, errors.New("the license file is empty")
		}
		return map[string]any{"bytes": len(b)}, nil
	case SensorImageURL:
		return nil, ValidateImageURL(strings.TrimSpace(string(b)))
	case CustomerID:
		if v := strings.TrimSpace(string(b)); v == "" || strings.ContainsAny(v, " \t\r\n") {
			return nil, errors.New("the Customer ID must be one word, without spaces")
		}
		return nil, nil
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil, errors.New("empty value")
	}
	return nil, nil
}
