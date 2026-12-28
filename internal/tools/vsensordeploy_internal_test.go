package tools

import (
	"strings"
	"testing"

	"github.com/jlagermann/fleet-mcp/internal/vsphere"
)

func TestDeployInputsValidation(t *testing.T) {
	d := &Deps{}
	base := deployArgs{Image: "img", Name: "vs", ESXiHost: "h", Datastore: "ds", MgmtNetwork: "m", MonitorNetwork: "mon", License: "customer_id"}
	cases := []struct {
		mod  func(*deployArgs)
		want string
	}{
		{func(a *deployArgs) { a.Image = "" }, "missing: image"},
		{func(a *deployArgs) { a.License = "" }, "missing: license"},
		{func(a *deployArgs) { a.IP = "10.0.0.5" }, "with prefix"},
		{func(a *deployArgs) { a.IP = "10.0.0.5/24" }, "needs gateway"},
		{func(a *deployArgs) { a.IP = "10.0.0.5/24"; a.Gateway = "10.0.1.1" }, "is not in"},
		{func(a *deployArgs) { a.IP = "10.0.0.5/24"; a.Gateway = "10.0.0.1" }, "needs dns"},
		{func(a *deployArgs) { a.IP = "10.0.0.5/24"; a.Gateway = "10.0.0.1"; a.DNS = []string{"x"} }, "not an IPv4"},
		{func(a *deployArgs) { a.Gateway = "10.0.0.1" }, "omit all three"},
	}
	for _, c := range cases {
		a := base
		c.mod(&a)
		_, _, err := d.deployInputs(a)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("got %v, want error containing %q", err, c.want)
		}
	}
}

func TestStatusNext(t *testing.T) {
	on := &vsphere.VMStatus{Power: "poweredOn"}
	cases := []struct {
		st   map[string]any
		lic  string
		want string
	}{
		{map[string]any{}, "customer_id", "not found"},
		{map[string]any{"vm": &vsphere.VMStatus{Power: "poweredOff"}}, "customer_id", "poweredOff"},
		{map[string]any{"vm": on, "joined": false, "minutes_since_boot": 3}, "customer_id", "first boot"},
		{map[string]any{"vm": on, "joined": false, "minutes_since_boot": 40}, "customer_id", "failed license download"},
		{map[string]any{"vm": on, "joined": true, "fleet_sensor": map[string]any{"sensor_license": map[string]any{"active": false}}}, "customer_id", "no active sensor license"},
		{map[string]any{"vm": on, "joined": true, "fleet_sensor": map[string]any{"sensor_license": map[string]any{"active": false, "default": true}}}, "customer_id", "built-in default license"},
		{map[string]any{"vm": on, "joined": true, "fleet_sensor": map[string]any{"detail_error": "503"}}, "customer_id", "still collecting"},
		{map[string]any{"vm": on, "joined": true, "fleet_sensor": map[string]any{"connected": false, "sensor_license": map[string]any{"active": true}}}, "customer_id", "self-upgrade"},
		{map[string]any{"vm": on, "joined": true, "minutes_since_boot": 2, "fleet_sensor": map[string]any{"connected": false, "sensor_license": map[string]any{"active": false}}}, "customer_id", "not reconnected"},
		{map[string]any{"vm": on, "joined": true, "fleet_sensor": map[string]any{"connected": true, "sensor_license": map[string]any{"active": true}}}, "customer_id", "fm_group_manage"},
	}
	for i, c := range cases {
		if got := statusNext(c.st, "vs", c.lic); !strings.Contains(got, c.want) {
			t.Errorf("case %d: %q does not contain %q", i, got, c.want)
		}
	}
}
