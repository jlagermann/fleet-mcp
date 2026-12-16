package vsphere

import (
	"testing"

	"github.com/vmware/govmomi/vim25/types"
)

func TestKeyFor(t *testing.T) {
	newer := &OVF{Properties: []Property{{Key: "Corelight_network_eth0_ipv4_static_address"}, {Key: "Corelight_Fleet_Server"}}}
	older := &OVF{Properties: []Property{{Key: "Corelight_net_iface_ip"}}}
	if k := newer.KeyFor(RoleAddress); k != "Corelight_network_eth0_ipv4_static_address" {
		t.Errorf("newer address key = %q", k)
	}
	if k := older.KeyFor(RoleAddress); k != "Corelight_net_iface_ip" {
		t.Errorf("older address key = %q", k)
	}
	if k := older.KeyFor(RoleFedRAMP); k != "" {
		t.Errorf("missing role gave %q", k)
	}
}

func TestNetmask(t *testing.T) {
	for bits, want := range map[int]string{24: "255.255.255.0", 16: "255.255.0.0", 27: "255.255.255.224"} {
		if got := Netmask(bits); got != want {
			t.Errorf("Netmask(%d) = %s, want %s", bits, got, want)
		}
	}
}

func TestDeployStateBindsSecrets(t *testing.T) {
	a := &DeployPlan{props: map[string]string{"Corelight_Customer_ID": "one"}}
	b := &DeployPlan{props: map[string]string{"Corelight_Customer_ID": "two"}}
	if sa, sb := a.State().([]any), b.State().([]any); sa[11] == sb[11] {
		t.Error("a changed secret did not change the plan state")
	}
}

func TestNameMap(t *testing.T) {
	ref := func(typ, v string) types.ManagedObjectReference {
		return types.ManagedObjectReference{Type: typ, Value: v}
	}
	oc := []types.ObjectContent{
		{Obj: ref("Network", "network-1"), PropSet: []types.DynamicProperty{{Name: "name", Val: "Mgmt"}}},
		{Obj: ref("DistributedVirtualPortgroup", "dvportgroup-2"), PropSet: []types.DynamicProperty{{Name: "name", Val: "Mgmt-mirror"}}},
		{Obj: ref("Network", "network-3")},
	}
	m := nameMap(oc)
	if len(m) != 2 || m["Mgmt"].Value != "network-1" || m["Mgmt-mirror"].Value != "dvportgroup-2" {
		t.Errorf("nameMap = %v", m)
	}
}
