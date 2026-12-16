package vsphere

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vmware/govmomi/vapi/library"
)

// testOVF has the shape of a Corelight vSphere image's descriptor; the
// values are made up.
const testOVF = `<?xml version="1.0" encoding="UTF-8"?>
<Envelope xmlns="http://schemas.dmtf.org/ovf/envelope/1" xmlns:ovf="http://schemas.dmtf.org/ovf/envelope/1" xmlns:rasd="http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData" xmlns:vmw="http://www.vmware.com/schema/ovf">
  <References><File ovf:href="test-disk1.vmdk" ovf:id="file1"/></References>
  <DiskSection>
    <Info>Virtual disk information</Info>
    <Disk ovf:capacity="64" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="vmdisk1" ovf:fileRef="file1"/>
    <Disk ovf:capacity="500" ovf:capacityAllocationUnits="byte * 2^30" ovf:diskId="vmdisk2"/>
  </DiskSection>
  <NetworkSection>
    <Info>The list of logical networks</Info>
    <Network ovf:name="VM Network"><Description>The VM network</Description></Network>
    <Network ovf:name="Monitoring Network"><Description>The Monitoring network</Description></Network>
  </NetworkSection>
  <VirtualSystem ovf:id="corelight">
    <VirtualHardwareSection ovf:transport="com.vmware.guestInfo">
      <Item><rasd:AllocationUnits>hertz * 10^6</rasd:AllocationUnits><rasd:ResourceType>3</rasd:ResourceType><rasd:VirtualQuantity>4</rasd:VirtualQuantity></Item>
      <Item><rasd:AllocationUnits>byte * 2^20</rasd:AllocationUnits><rasd:ResourceType>4</rasd:ResourceType><rasd:VirtualQuantity>16384</rasd:VirtualQuantity></Item>
    </VirtualHardwareSection>
    <ProductSection>
      <Info>Information about the installed software</Info>
      <Property ovf:key="Corelight_network_eth0_ipv4_static_address" ovf:type="string" ovf:userConfigurable="true">
        <Label>IP</Label>
        <Description>The IPv4 address of the
          management interface.</Description>
      </Property>
      <Property ovf:key="Corelight_Fleet_Community_String" ovf:type="string" ovf:userConfigurable="true"><Description>Pre-shared secret.</Description></Property>
      <Property ovf:key="Corelight_Customer_ID" ovf:type="string" ovf:userConfigurable="true"><Description>Customer ID.</Description></Property>
      <Property ovf:key="Corelight_FedRAMP_Mode" ovf:type="boolean" ovf:userConfigurable="true" ovf:value="False"><Description>FedRAMP.</Description></Property>
    </ProductSection>
  </VirtualSystem>
</Envelope>`

func TestParseOVF(t *testing.T) {
	o, err := ParseOVF([]byte(testOVF))
	if err != nil {
		t.Fatal(err)
	}
	if o.CPUs != 4 || o.MemoryMB != 16384 {
		t.Errorf("hardware = %d CPUs, %d MB", o.CPUs, o.MemoryMB)
	}
	if fmt.Sprint(o.DisksGB) != "[64 500]" || fmt.Sprint(o.Networks) != "[VM Network Monitoring Network]" {
		t.Errorf("disks %v networks %v", o.DisksGB, o.Networks)
	}
	if o.Transport != "com.vmware.guestInfo" || len(o.Properties) != 4 {
		t.Fatalf("transport %q, %d properties", o.Transport, len(o.Properties))
	}
	ip, _ := o.Property("Corelight_network_eth0_ipv4_static_address")
	if ip.Secret || ip.Description != "The IPv4 address of the management interface." {
		t.Errorf("ip property = %+v", ip)
	}
	for _, k := range []string{"Corelight_Fleet_Community_String", "Corelight_Customer_ID"} {
		if p, _ := o.Property(k); !p.Secret {
			t.Errorf("%s should be secret", k)
		}
	}
	if p, _ := o.Property("Corelight_FedRAMP_Mode"); p.Default != "False" || p.Type != "boolean" {
		t.Errorf("fedramp = %+v", p)
	}
	if _, err := ParseOVF([]byte("<Envelope/>")); err == nil {
		t.Error("empty descriptor accepted")
	}
}

func TestVersions(t *testing.T) {
	for name, want := range map[string]string{
		"corelight-release-29.2.8-vmware-3061178263.ova": "29.2.8",
		"corelight-release-28.2.4-vmware":                "28.2.4",
		"corelight-release-27-vmware":                    "27",
		"ubuntu-22.04.4-live-server-amd64":               "",
	} {
		if got := VersionFromName(name); got != want {
			t.Errorf("VersionFromName(%q) = %q, want %q", name, got, want)
		}
	}
	order := []string{"", "27", "28.2.4", "29.2.8", "29.2.10", "29.3.0", "29.3.0-ca13"}
	for i := 1; i < len(order); i++ {
		if CompareVersions(order[i-1], order[i]) >= 0 || CompareVersions(order[i], order[i-1]) <= 0 {
			t.Errorf("%q should sort before %q", order[i-1], order[i])
		}
	}
	if DefaultItemName("29.2.8") != "corelight-release-29.2.8-vmware" || DefaultItemName("") != "" {
		t.Error("DefaultItemName")
	}
}

func TestSensorImage(t *testing.T) {
	desc := ImageDescription(&Probe{Version: "29.2.8", FileName: "corelight-release-29.2.8-vmware-1.ova", SHA256: "ab"})
	empty := ImageDescription(&Probe{FileName: "x.ova"})
	other := "Ubuntu template"
	for _, c := range []struct {
		name, typ string
		desc      *string
		ok        bool
		version   string
	}{
		{"fmtest-29.2.8", "ovf", &desc, true, "29.2.8"},                 // custom name, import description
		{"corelight-release-28.2.4-vmware", "ovf", nil, true, "28.2.4"}, // by name
		{"corelight-release-27-vmware", "ovf", &other, true, "27"},      // name wins over an unrelated description
		{"my-sensor", "ovf", &empty, true, ""},                          // imported without a known version
		{"corelight-fleet-manager", "ovf", nil, false, ""},              // not a sensor
		{"ubuntu-22.04.4-live-server-amd64", "iso", nil, false, ""},     // not a template
		{"corelight-release-29.2.8-vmware", "iso", &desc, false, ""},    // not a template
		{"vm-template", "ovf", &other, false, ""},                       // unrelated template
	} {
		img, ok := SensorImage(library.Item{Name: c.name, Type: c.typ, Description: c.desc}, "L")
		if ok != c.ok || (ok && (img.Version != c.version || img.Library != "L")) {
			t.Errorf("%s: ok %v version %q, want %v %q", c.name, ok, img.Version, c.ok, c.version)
		}
	}
	if !strings.HasPrefix(desc, "Corelight virtual sensor 29.2.8, imported by fleet-mcp from corelight-release-29.2.8-vmware-1.ova (SHA-256 ab)") {
		t.Errorf("description = %q", desc)
	}
}

func TestScrub(t *testing.T) {
	raw := "https://cdn.example.com/x/corelight-release-29.2.8-vmware-1.ova?Expires=1797530792&Signature=AbC~def-123__&Key-Pair-Id=K2Z"
	for _, msg := range []string{
		"Get " + raw + ": EOF",
		`{"uri":"` + jsonEscaped(raw) + `"}`,
		"source " + html(raw),
		"bad Signature=AbC~def-123__ here",
	} {
		got := Scrub(msg, raw)
		if strings.Contains(got, "AbC~def") || strings.Contains(got, "K2Z") {
			t.Errorf("Scrub left the signature in %q", got)
		}
	}
	if got := Scrub("plain Signature=xyz", ""); strings.Contains(got, "xyz") {
		t.Errorf("Scrub without a URL = %q", got)
	}
	if got := SanitizeURL(raw); got != "https://cdn.example.com/x/corelight-release-29.2.8-vmware-1.ova" {
		t.Errorf("SanitizeURL = %q", got)
	}
}

// testOVA builds the start of an OVA: descriptor, manifest, then a disk.
func testOVA(t *testing.T, ovf string, goodManifest bool) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(ovf))
	ovfHex := hex.EncodeToString(sum[:])
	if !goodManifest {
		ovfHex = strings.Repeat("0", 64)
	}
	disk := bytes.Repeat([]byte{7}, 300<<10)
	dsum := sha256.Sum256(disk)
	mf := fmt.Sprintf("SHA256(corelight-release-29.2.8-vmware.ovf)= %s\nSHA256(corelight-release-29.2.8-vmware-disk1.vmdk)= %s\n", ovfHex, hex.EncodeToString(dsum[:]))
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, f := range []struct {
		name string
		body []byte
	}{{"corelight-release-29.2.8-vmware.ovf", []byte(ovf)}, {"corelight-release-29.2.8-vmware.mf", []byte(mf)}, {"corelight-release-29.2.8-vmware-disk1.vmdk", disk}} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestProbeURL(t *testing.T) {
	ova := testOVA(t, testOVF, true)
	var gotRange string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("Signature") != "s3cr3t" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		gotRange = r.Header.Get("Range")
		w.Header().Set("X-Amz-Meta-Sha256", strings.Repeat("AB", 32))
		http.ServeContent(w, r, "x.ova", time.Time{}, bytes.NewReader(ova))
	}))
	defer srv.Close()
	exp := time.Now().Add(20 * time.Hour).Unix()
	raw := fmt.Sprintf("%s/content/corelight-release-29.2.8-vmware-3061178263.ova?Expires=%d&Signature=s3cr3t", srv.URL, exp)

	p, err := ProbeURL(context.Background(), srv.Client(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if gotRange != fmt.Sprintf("bytes=0-%d", headBytes-1) {
		t.Errorf("range %q", gotRange)
	}
	if p.Version != "29.2.8" || p.Size != int64(len(ova)) || p.SHA256 != strings.Repeat("ab", 32) {
		t.Errorf("probe = version %q size %d sha %q", p.Version, p.Size, p.SHA256)
	}
	if p.Expires == nil || p.Expires.Unix() != exp {
		t.Errorf("expires = %v", p.Expires)
	}
	if !p.ManifestOK || len(p.Manifest) != 2 || p.OVF == nil || p.SourceThumbprintSHA1 == "" {
		t.Errorf("manifestOK %v manifest %d ovf %v thumb %q", p.ManifestOK, len(p.Manifest), p.OVF != nil, p.SourceThumbprintSHA1)
	}

	// A refused link must not echo the URL.
	_, err = ProbeURL(context.Background(), srv.Client(), strings.Replace(raw, "s3cr3t", "wrong", 1))
	if err == nil || strings.Contains(err.Error(), "wrong") || strings.Contains(err.Error(), srv.URL) {
		t.Errorf("refused probe error = %v", err)
	}
	// A server that is down: the client error names the URL; it must be scrubbed.
	down := strings.Replace(raw, srv.URL, "https://127.0.0.1:1", 1)
	_, err = ProbeURL(context.Background(), srv.Client(), down)
	if err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("unreachable probe error = %v", err)
	}
	// Not an OVA, or not https.
	for _, bad := range []string{"http://x/y.ova", "https://x/y.zip", "::"} {
		if _, err := ProbeURL(context.Background(), nil, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestProbeManifestMismatch(t *testing.T) {
	ova := testOVA(t, testOVF, false)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "x.ova", time.Time{}, bytes.NewReader(ova))
	}))
	defer srv.Close()
	p, err := ProbeURL(context.Background(), srv.Client(), srv.URL+"/corelight-release-29.2.8-vmware.ova")
	if err != nil {
		t.Fatal(err)
	}
	if p.ManifestOK {
		t.Error("a descriptor that does not match its manifest was accepted")
	}
}

func TestRegistry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vsphere.json")
	r := NewRegistry(path)
	if _, err := r.Get(""); err == nil || !strings.Contains(err.Error(), "no vCenter is configured") {
		t.Errorf("empty registry: %v", err)
	}
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`[{"name":"lab","url":"vcenter.example.com","username":"u","library":"Corelight","cert_sha256":"AB:` + strings.Repeat("CD", 31) + `"}]`)
	ep, err := r.Get("")
	if err != nil {
		t.Fatal(err)
	}
	if ep.Host() != "vcenter.example.com" || ep.Library != "Corelight" {
		t.Errorf("endpoint = %+v host %q", ep, ep.Host())
	}
	write(`[{"name":"a","url":"https://a","username":"u"},{"name":"b","url":"https://b","username":"u","default":true}]`)
	if ep, _ := r.Get(""); ep.Name != "b" {
		t.Errorf("default = %q", ep.Name)
	}
	if _, err := r.Get("c"); err == nil {
		t.Error("unknown name accepted")
	}
	for _, bad := range []string{
		`[{"name":"a","url":"http://a","username":"u"}]`,
		`[{"name":"a","url":"https://u:p@a","username":"u"}]`,
		`[{"name":"a","url":"https://a"}]`,
		`[{"name":"a","url":"https://a","username":"u","cert_sha256":"xyz"}]`,
		`[{"name":"a","url":"https://a","username":"u"},{"name":"A","url":"https://b","username":"u"}]`,
	} {
		write(bad)
		if _, err := r.List(); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if got := colonHex("ab01"); got != "AB:01" {
		t.Errorf("colonHex = %q", got)
	}
}

func TestParseOVFEULA(t *testing.T) {
	o, err := ParseOVF([]byte(testOVF))
	if err != nil {
		t.Fatal(err)
	}
	if o.EULA {
		t.Error("image without EulaSection reported a EULA")
	}
	withEULA := strings.Replace(testOVF, "    <ProductSection>", "    <EulaSection><Info>License</Info><License>Terms</License></EulaSection>\n    <ProductSection>", 1)
	if o, err = ParseOVF([]byte(withEULA)); err != nil || !o.EULA {
		t.Errorf("EulaSection not detected (err %v)", err)
	}
}
