package fleet

import (
	"encoding/json"
	"testing"
)

// Shaped like a Fleet Manager 29.2.12 sensor policy: the detect_traceroute
// settings have no cl:default, packages.metadata has their defaults.
const policy29212 = `{
 "configuration.metadata": {"properties": {
  "bro.pkgs.corelight.detect_traceroute.config.icmp_time_exceeded_interval": {"cl:type": "UnsignedInteger"},
  "bro.pkgs.corelight.detect_traceroute.config.require_low_ttl_packets": {"cl:type": "Boolean"},
  "bro.pkgs.corelight.detect_traceroute.loaded": {"cl:type": "Boolean"},
  "bro.pkgs.corelight.zeek_community_id.config.do_base64": {"cl:type": "Boolean"},
  "bro.pkgs.corelight.dns_tunnels.config.reporting_threshold": {"cl:type": "UnsignedInteger", "cl:default": "4096"}
 }},
 "packages.metadata": [
  {"name": "corelight:detect-traceroute", "metadata": {"configuration": [
   {"key": "bro.pkgs.corelight.detect_traceroute.config.icmp_time_exceeded_interval", "default": "180"},
   {"key": "bro.pkgs.corelight.detect_traceroute.config.require_low_ttl_packets", "default": "1"}]}},
  {"name": "corelight:zeek-community-id", "metadata": {"features": [
   {"key": "bro.pkgs.corelight.zeek_community_id.config.do_base64", "default": true}]}},
  {"name": "corelight:dns-tunnels", "metadata": {"configuration": [
   {"key": "bro.pkgs.corelight.dns_tunnels.config.reporting_threshold", "default": "9999"}]}}
 ]}`

func TestFillPackageDefaults(t *testing.T) {
	var pol map[string]any
	if err := json.Unmarshal([]byte(policy29212), &pol); err != nil {
		t.Fatal(err)
	}
	if n := FillPackageDefaults(pol); n != 3 {
		t.Fatalf("filled %d defaults, want 3", n)
	}
	props := pol["configuration.metadata"].(map[string]any)["properties"].(map[string]any)
	want := map[string]any{
		"bro.pkgs.corelight.detect_traceroute.config.icmp_time_exceeded_interval": "180",
		"bro.pkgs.corelight.detect_traceroute.config.require_low_ttl_packets":     "1",
		"bro.pkgs.corelight.zeek_community_id.config.do_base64":                   "1",
		// an existing cl:default wins
		"bro.pkgs.corelight.dns_tunnels.config.reporting_threshold": "4096",
		// no default anywhere: left alone
		"bro.pkgs.corelight.detect_traceroute.loaded": nil,
	}
	for k, w := range want {
		got := props[k].(map[string]any)["cl:default"]
		if got != w {
			t.Errorf("%s: cl:default %v, want %v", k, got, w)
		}
	}
	if FillPackageDefaults(map[string]any{}) != 0 {
		t.Error("empty policy")
	}
}
