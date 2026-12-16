package vsphere

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/vapi/library"
	"github.com/vmware/govmomi/vapi/rest"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
)

// Session is a logged-in connection to one vCenter: the SOAP (vim25)
// client for inventory and VMs, and the REST client for content libraries.
type Session struct {
	Endpoint Endpoint
	Vim      *vim25.Client
	Rest     *rest.Client
	Library  *library.Manager
	Finder   *find.Finder
}

// Connect logs in to ep with password. Close the session when done.
func Connect(ctx context.Context, ep Endpoint, password, userAgent string) (*Session, error) {
	u, err := ep.baseURL()
	if err != nil {
		return nil, err
	}
	sdk := *u
	sdk.Path = "/sdk"
	sc := soap.NewClient(&sdk, ep.InsecureSkipVerify)
	if userAgent != "" {
		sc.UserAgent = userAgent
	}
	if ep.CertSHA256 != "" {
		h, err := normalizeSHA256(ep.CertSHA256)
		if err != nil {
			return nil, err
		}
		sc.SetThumbprint(sdk.Host, colonHex(h))
	}
	vc, err := vim25.NewClient(ctx, sc)
	if err != nil {
		return nil, explainTLS(ctx, ep, sdk.Host, err)
	}
	user := url.UserPassword(ep.Username, password)
	if err := session.NewManager(vc).Login(ctx, user); err != nil {
		return nil, fmt.Errorf("vCenter %s login as %s: %w", ep.Name, ep.Username, err)
	}
	rc := rest.NewClient(vc)
	if err := rc.Login(ctx, user); err != nil {
		_ = session.NewManager(vc).Logout(ctx)
		return nil, fmt.Errorf("vCenter %s REST login as %s: %w", ep.Name, ep.Username, err)
	}
	return &Session{Endpoint: ep, Vim: vc, Rest: rc, Library: library.NewManager(rc), Finder: find.NewFinder(vc, true)}, nil
}

// Close logs out of both APIs.
func (s *Session) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.Rest.Logout(ctx)
	_ = session.NewManager(s.Vim).Logout(ctx)
}

// explainTLS turns a certificate error into one that names the server's
// fingerprint, so the user can pin it with cert_sha256 after checking it.
func explainTLS(ctx context.Context, ep Endpoint, hostport string, err error) error {
	msg := err.Error()
	if !strings.Contains(msg, "certificate") && !strings.Contains(msg, "x509") && !strings.Contains(msg, "thumbprint") {
		return fmt.Errorf("vCenter %s: %w", ep.Name, err)
	}
	fp, ferr := ServerFingerprint(ctx, hostport)
	if ferr != nil {
		return fmt.Errorf("vCenter %s: %w", ep.Name, err)
	}
	if ep.CertSHA256 != "" {
		return fmt.Errorf("vCenter %s presents a certificate with SHA-256 %s, which does not match cert_sha256 in vsphere.json; if the certificate was replaced, check the new one and update cert_sha256", ep.Name, fp)
	}
	return fmt.Errorf("vCenter %s's certificate is not trusted by this machine (%v). Its SHA-256 fingerprint is %s: compare it with the vCenter's certificate (vSphere Client > Administration > Certificates), then add \"cert_sha256\": %q to its entry in vsphere.json", ep.Name, err, fp, fp)
}

// ServerFingerprint returns the SHA-256 of the certificate a TLS server
// presents, without trusting it. Nothing is sent but the handshake.
func ServerFingerprint(ctx context.Context, hostport string) (string, error) {
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		hostport = net.JoinHostPort(hostport, "443")
	}
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // reading the certificate only, to show its fingerprint
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		return "", err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", errors.New("no certificate")
	}
	sum := sha256.Sum256(certs[0].Raw)
	return hex.EncodeToString(sum[:]), nil
}
