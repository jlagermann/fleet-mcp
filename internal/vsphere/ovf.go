package vsphere

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// OVF is what a sensor image's OVF descriptor says about deploying it.
// Property keys differ between image versions (29.2.8 renamed the static
// IPv4 settings), so callers read them from here instead of assuming them.
type OVF struct {
	Properties []Property `json:"properties"`
	Networks   []string   `json:"networks"`
	CPUs       int        `json:"cpus,omitempty"`
	MemoryMB   int        `json:"memory_mb,omitempty"`
	DisksGB    []int64    `json:"disks_gb,omitempty"`
	// Transport is how property values reach the guest
	// (com.vmware.guestInfo for Corelight images).
	Transport string `json:"transport,omitempty"`
	// EULA is true when the descriptor has a license agreement
	// (EulaSection); deploying accepts it.
	EULA bool `json:"eula,omitempty"`
}

// Property is one vApp property.
type Property struct {
	Key         string `json:"key"`
	Type        string `json:"type,omitempty"`
	Default     string `json:"default,omitempty"`
	Description string `json:"description,omitempty"`
	// Secret marks values that must come from fleet-mcp's secret store
	// (community string, Customer ID, seedling key), never the chat.
	Secret bool `json:"secret,omitempty"`
}

// Property looks up a property by key.
func (o *OVF) Property(key string) (Property, bool) {
	for _, p := range o.Properties {
		if p.Key == key {
			return p, true
		}
	}
	return Property{}, false
}

type ovfEnvelope struct {
	Disks    []ovfDisk    `xml:"DiskSection>Disk"`
	Networks []ovfNetwork `xml:"NetworkSection>Network"`
	System   struct {
		Hardware struct {
			Transport string    `xml:"transport,attr"`
			Items     []ovfItem `xml:"Item"`
		} `xml:"VirtualHardwareSection"`
		Eulas []struct {
			License string `xml:"License"`
		} `xml:"EulaSection"`
		Products []struct {
			Transport  string        `xml:"transport,attr"`
			Properties []ovfProperty `xml:"Property"`
		} `xml:"ProductSection"`
	} `xml:"VirtualSystem"`
}

type ovfDisk struct {
	Capacity string `xml:"capacity,attr"`
	Units    string `xml:"capacityAllocationUnits,attr"`
}

type ovfNetwork struct {
	Name string `xml:"name,attr"`
}

type ovfItem struct {
	ResourceType    int    `xml:"ResourceType"`
	VirtualQuantity string `xml:"VirtualQuantity"`
	AllocationUnits string `xml:"AllocationUnits"`
}

type ovfProperty struct {
	Key         string `xml:"key,attr"`
	Type        string `xml:"type,attr"`
	Value       string `xml:"value,attr"`
	Description string `xml:"Description"`
}

// ParseOVF reads an OVF descriptor.
func ParseOVF(b []byte) (*OVF, error) {
	var env ovfEnvelope
	if err := xml.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("OVF descriptor: %w", err)
	}
	o := &OVF{Transport: env.System.Hardware.Transport}
	o.EULA = len(env.System.Eulas) > 0
	for _, n := range env.Networks {
		if n.Name != "" {
			o.Networks = append(o.Networks, n.Name)
		}
	}
	for _, it := range env.System.Hardware.Items {
		q, _ := strconv.Atoi(strings.TrimSpace(it.VirtualQuantity))
		switch it.ResourceType {
		case 3: // processor
			o.CPUs = q
		case 4: // memory
			o.MemoryMB = int(scaleBytes(int64(q), it.AllocationUnits, "byte * 2^20") / (1 << 20))
		}
	}
	for _, d := range env.Disks {
		n, err := strconv.ParseInt(strings.TrimSpace(d.Capacity), 10, 64)
		if err != nil {
			continue
		}
		o.DisksGB = append(o.DisksGB, scaleBytes(n, d.Units, "byte")/(1<<30))
	}
	for _, p := range env.System.Products {
		if o.Transport == "" {
			o.Transport = p.Transport
		}
		for _, q := range p.Properties {
			if q.Key == "" {
				continue
			}
			o.Properties = append(o.Properties, Property{
				Key: q.Key, Type: q.Type, Default: q.Value,
				Description: strings.Join(strings.Fields(q.Description), " "),
				Secret:      secretKey(q.Key),
			})
		}
	}
	if len(o.Properties) == 0 && len(o.Networks) == 0 {
		return nil, fmt.Errorf("OVF descriptor has no networks or properties")
	}
	return o, nil
}

var unitPattern = regexp.MustCompile(`^byte\s*\*\s*2\^(\d+)$`)

// scaleBytes converts n allocation units ("byte * 2^30") to bytes.
func scaleBytes(n int64, units, dflt string) int64 {
	u := strings.TrimSpace(units)
	if u == "" {
		u = dflt
	}
	if m := unitPattern.FindStringSubmatch(u); m != nil {
		p, _ := strconv.Atoi(m[1])
		return n << p
	}
	switch strings.ToLower(u) {
	case "megabytes", "mb":
		return n << 20
	case "gigabytes", "gb":
		return n << 30
	}
	return n
}

// secretKey reports whether a property holds a credential.
func secretKey(key string) bool {
	k := strings.ToLower(key)
	for _, s := range []string{"community", "customer_id", "seedling", "password", "secret", "token"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// Digest is a manifest entry.
type Digest struct {
	Algorithm string `json:"algorithm"`
	Hex       string `json:"hex"`
}

var manifestLine = regexp.MustCompile(`^(SHA1|SHA256|SHA512)\((.+)\)\s*=\s*([0-9A-Fa-f]+)$`)

// ParseManifest reads an OVA manifest (.mf): "SHA256(file)= hex" lines.
func ParseManifest(b []byte) map[string]Digest {
	out := map[string]Digest{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if m := manifestLine.FindStringSubmatch(strings.TrimSpace(sc.Text())); m != nil {
			out[m[2]] = Digest{Algorithm: m[1], Hex: strings.ToLower(m[3])}
		}
	}
	return out
}

var (
	versionInName = regexp.MustCompile(`(?i)corelight-release-(.+?)-vmware`)
	versionNum    = regexp.MustCompile(`^\d+(\.\d+)*`)
)

// VersionFromName finds the sensor version in an image or file name like
// corelight-release-29.2.8-vmware-3061178263.ova; "" if there is none.
func VersionFromName(name string) string {
	if m := versionInName.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return ""
}

// CompareVersions orders dotted versions numerically; a version with a
// suffix (29.3.0-ca13) sorts after its base. Unparsable versions sort first.
func CompareVersions(a, b string) int {
	na, nb := versionNum.FindString(a), versionNum.FindString(b)
	pa, pb := strings.Split(na, "."), strings.Split(nb, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return strings.Compare(a[len(na):], b[len(nb):])
}
