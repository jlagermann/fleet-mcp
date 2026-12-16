package vsphere

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/vapi/vcenter"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

// Role is what a vApp property sets on the sensor. The property keys for
// a role differ between image versions, so a deploy maps roles to the keys
// the chosen image's OVF actually has.
type Role string

// Roles of the Corelight vApp properties.
const (
	RoleAddress     Role = "address"
	RoleNetmask     Role = "netmask"
	RoleGateway     Role = "gateway"
	RoleDNS         Role = "dns"
	RoleDNSSearch   Role = "dns_search"
	RoleFleetServer Role = "fleet_server"
	RoleCommunity   Role = "community_string"
	RoleCustomerID  Role = "customer_id"
	RoleSeedling    Role = "seedling_key"
	RoleFedRAMP     Role = "fedramp"
)

// roleKeys lists the known property keys of each role, newest first.
// 29.2.8 renamed the static IPv4 settings (28.x: Corelight_net_iface_ip,
// _subnet, _gateway).
var roleKeys = map[Role][]string{
	RoleAddress:     {"Corelight_network_eth0_ipv4_static_address", "Corelight_net_iface_ip"},
	RoleNetmask:     {"Corelight_network_eth0_ipv4_static_subnet", "Corelight_net_iface_subnet"},
	RoleGateway:     {"Corelight_network_eth0_ipv4_static_gateway_address", "Corelight_net_iface_gateway"},
	RoleDNS:         {"Corelight_net_iface_resolvers"},
	RoleDNSSearch:   {"Corelight_net_iface_dns_search"},
	RoleFleetServer: {"Corelight_Fleet_Server"},
	RoleCommunity:   {"Corelight_Fleet_Community_String"},
	RoleCustomerID:  {"Corelight_Customer_ID"},
	RoleSeedling:    {"Seedling_key"},
	RoleFedRAMP:     {"Corelight_FedRAMP_Mode"},
}

// secretRoles are never shown or logged.
var secretRoles = map[Role]bool{RoleCommunity: true, RoleCustomerID: true, RoleSeedling: true}

// KeyFor returns the image's property key for a role, or "".
func (o *OVF) KeyFor(r Role) string {
	for _, k := range roleKeys[r] {
		if _, ok := o.Property(k); ok {
			return k
		}
	}
	return ""
}

// Monitoring and management networks of the Corelight OVF.
const (
	OVFMgmtNetwork    = "VM Network"
	OVFMonitorNetwork = "Monitoring Network"
)

// DeployOptions are the user's choices for a new virtual sensor.
type DeployOptions struct {
	Library, Image string
	Name           string
	// Host is the ESXi host's name in vCenter.
	Host      string
	Datastore string
	// Folder is a VM folder path; relative paths are under the
	// datacenter's VM folder. Empty means the datacenter's VM folder.
	Folder         string
	MgmtNetwork    string
	MonitorNetwork string
	// CPUs and MemoryGB override the image's sizing when set.
	CPUs     int
	MemoryGB int
	Thick    bool
	PowerOn  bool
	// Values are the non-secret property values by role; Secrets are
	// the secret ones (community string, Customer ID or seedling key).
	Values  map[Role]string
	Secrets map[Role]string
}

// NetworkMapping maps an OVF network to a port group.
type NetworkMapping struct {
	OVF       string `json:"ovf_network"`
	PortGroup string `json:"port_group"`
	ID        string `json:"id,omitempty"`
}

// DeployPlan is a checked deploy: what will be created, and why it can or
// cannot be.
type DeployPlan struct {
	VSphere      string           `json:"vsphere"`
	Image        Image            `json:"image"`
	Name         string           `json:"name"`
	Host         string           `json:"esxi_host"`
	Datastore    Datastore        `json:"datastore"`
	Folder       string           `json:"folder"`
	Networks     []NetworkMapping `json:"networks"`
	CPUs         int              `json:"cpus"`
	MemoryMB     int              `json:"memory_mb"`
	DisksGB      []int64          `json:"disks_gb"`
	Provisioning string           `json:"disk_provisioning"`
	PowerOn      bool             `json:"power_on"`
	// Properties are the vApp property values, secrets shown as
	// "[secret]".
	Properties map[string]string `json:"properties"`
	Blockers   []string          `json:"blockers,omitempty"`
	Warnings   []string          `json:"warnings,omitempty"`
	Steps      []string          `json:"steps"`

	hostID, poolID, folderID string
	ovf                      *OVF
	props                    map[string]string
	imageCPUs, imageMemMB    int
}

// State is what a confirm token binds: every choice, and a digest of the
// secret values so a changed secret needs a new preview.
func (p *DeployPlan) State() any {
	keys := make([]string, 0, len(p.props))
	for k := range p.props {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, p.props[k])
	}
	return []any{p.Image.ID, p.Name, p.hostID, p.poolID, p.folderID, p.Datastore.ID, p.Networks, p.CPUs, p.MemoryMB,
		p.Provisioning, p.PowerOn, hex.EncodeToString(h.Sum(nil)), len(p.Blockers)}
}

// Netmask converts a prefix length to a dotted IPv4 netmask.
func Netmask(bits int) string {
	m := net.CIDRMask(bits, 32)
	return net.IP(m).String()
}

// hostInfo is what a deploy needs to know about an ESXi host.
type hostInfo struct {
	ref         types.ManagedObjectReference
	pool        types.ManagedObjectReference
	dc          mo.Datacenter
	state       string
	maintenance bool
	datastores  map[string]types.ManagedObjectReference
	networks    map[string]types.ManagedObjectReference
	networkRefs int
}

func (s *Session) containerNames(ctx context.Context, kind string) (map[string]types.ManagedObjectReference, error) {
	v, err := view.NewManager(s.Vim).CreateContainerView(ctx, s.Vim.ServiceContent.RootFolder, []string{kind}, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = v.Destroy(context.Background()) }()
	var oc []types.ObjectContent
	if err := v.Retrieve(ctx, []string{kind}, []string{"name"}, &oc); err != nil {
		return nil, err
	}
	return nameMap(oc), nil
}

func (s *Session) names(ctx context.Context, refs []types.ManagedObjectReference) (map[string]types.ManagedObjectReference, error) {
	out := map[string]types.ManagedObjectReference{}
	if len(refs) == 0 {
		return out, nil
	}
	var oc []types.ObjectContent
	if err := property.DefaultCollector(s.Vim).Retrieve(ctx, refs, []string{"name"}, &oc); err != nil {
		return nil, err
	}
	return nameMap(oc), nil
}

func (s *Session) findHost(ctx context.Context, name string) (*hostInfo, error) {
	hosts, err := s.containerNames(ctx, "HostSystem")
	if err != nil {
		return nil, fmt.Errorf("listing ESXi hosts: %w", err)
	}
	ref, ok := hosts[name]
	if !ok {
		return nil, fmt.Errorf("no ESXi host named %q; hosts: %s", name, strings.Join(sortedKeys(hosts), ", "))
	}
	pc := property.DefaultCollector(s.Vim)
	var h mo.HostSystem
	if err := pc.RetrieveOne(ctx, ref, []string{"parent", "runtime", "datastore", "network"}, &h); err != nil {
		return nil, err
	}
	hi := &hostInfo{ref: ref, state: string(h.Runtime.ConnectionState), maintenance: h.Runtime.InMaintenanceMode}
	if h.Parent == nil {
		return nil, fmt.Errorf("ESXi host %s has no compute resource", name)
	}
	var cr mo.ComputeResource
	if err := pc.RetrieveOne(ctx, *h.Parent, []string{"resourcePool"}, &cr); err != nil {
		return nil, err
	}
	if cr.ResourcePool == nil {
		return nil, fmt.Errorf("ESXi host %s has no resource pool", name)
	}
	hi.pool = *cr.ResourcePool
	anc, err := mo.Ancestors(ctx, s.Vim, pc.Reference(), ref)
	if err != nil {
		return nil, err
	}
	for _, a := range anc {
		if a.Self.Type == "Datacenter" {
			if err := pc.RetrieveOne(ctx, a.Self, []string{"name", "vmFolder"}, &hi.dc); err != nil {
				return nil, err
			}
		}
	}
	if hi.dc.Self.Value == "" {
		return nil, fmt.Errorf("ESXi host %s is not in a datacenter", name)
	}
	if hi.datastores, err = s.names(ctx, h.Datastore); err != nil {
		return nil, err
	}
	hi.networkRefs = len(h.Network)
	if hi.networks, err = s.names(ctx, h.Network); err != nil {
		return nil, err
	}
	return hi, nil
}

// nameMap maps the "name" property of each object to its reference. It
// reads the raw property: decoding into mo.ManagedEntity loses the name
// of networks and port groups, whose mo types have their own Name field.
func nameMap(oc []types.ObjectContent) map[string]types.ManagedObjectReference {
	out := map[string]types.ManagedObjectReference{}
	for _, o := range oc {
		for _, p := range o.PropSet {
			if n, ok := p.Val.(string); ok && p.Name == "name" && n != "" {
				out[n] = o.Obj
			}
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// lookupFold finds a name exactly, or else case-insensitively when only
// one name matches (port group names are case-sensitive in vCenter, and
// users often type them in lower case).
func lookupFold(m map[string]types.ManagedObjectReference, name string) (string, types.ManagedObjectReference, bool) {
	if r, ok := m[name]; ok {
		return name, r, true
	}
	var hit string
	n := 0
	for k := range m {
		if strings.EqualFold(k, name) {
			hit = k
			n++
		}
	}
	if n == 1 {
		return hit, m[hit], true
	}
	return "", types.ManagedObjectReference{}, false
}

// PlanDeploy checks a deploy without changing anything.
func (s *Session) PlanDeploy(ctx context.Context, o DeployOptions) (*DeployPlan, error) {
	p := &DeployPlan{VSphere: s.Endpoint.Name, Name: o.Name, Host: o.Host, PowerOn: o.PowerOn, Properties: map[string]string{}, props: map[string]string{}}
	block := func(f string, a ...any) { p.Blockers = append(p.Blockers, fmt.Sprintf(f, a...)) }
	warn := func(f string, a ...any) { p.Warnings = append(p.Warnings, fmt.Sprintf(f, a...)) }

	if o.Name == "" {
		return nil, errors.New("name (the VM name) is required")
	}
	it, err := s.FindImage(ctx, o.Library, o.Image)
	if err != nil {
		return nil, err
	}
	img, isImage := SensorImage(*it, o.Library)
	if !isImage {
		img = Image{Name: it.Name, ID: it.ID, Library: o.Library}
		warn("%s is not recognised as a Corelight sensor image; check it is the one you mean", it.Name)
	}
	p.Image = img
	if p.ovf, err = s.ImageOVF(ctx, it.ID); err != nil {
		return nil, fmt.Errorf("reading %s's OVF descriptor: %w", it.Name, err)
	}
	p.DisksGB = p.ovf.DisksGB
	if p.ovf.EULA {
		warn("image %s has a license agreement (EULA); deploying accepts it on the user's behalf", img.Name)
	}
	p.imageCPUs, p.imageMemMB = p.ovf.CPUs, p.ovf.MemoryMB
	p.CPUs, p.MemoryMB = p.imageCPUs, p.imageMemMB
	if o.CPUs > 0 {
		p.CPUs = o.CPUs
	}
	if o.MemoryGB > 0 {
		p.MemoryMB = o.MemoryGB * 1024
	}
	if p.CPUs < p.imageCPUs || p.MemoryMB < p.imageMemMB {
		warn("%d vCPU / %d GB is below the image's %d vCPU / %d GB", p.CPUs, p.MemoryMB/1024, p.imageCPUs, p.imageMemMB/1024)
	}
	p.Provisioning = "thin"
	if o.Thick {
		p.Provisioning = "eagerZeroedThick"
	}

	// Properties: every role must map to a key the image has.
	set := func(r Role, v string) {
		k := p.ovf.KeyFor(r)
		if k == "" {
			if v != "" {
				block("image %s has no vApp property for %s (keys: %s); this image layout is not supported", img.Name, r, strings.Join(propertyKeys(p.ovf), ", "))
			}
			return
		}
		p.props[k] = v
		switch {
		case secretRoles[r] && v != "":
			p.Properties[k] = "[secret]"
		default:
			p.Properties[k] = v
		}
	}
	for _, r := range []Role{RoleAddress, RoleNetmask, RoleGateway, RoleDNS, RoleDNSSearch, RoleFleetServer, RoleFedRAMP} {
		set(r, o.Values[r])
	}
	for _, r := range []Role{RoleCommunity, RoleCustomerID, RoleSeedling} {
		set(r, o.Secrets[r])
	}
	if o.Secrets[RoleCustomerID] == "" && o.Secrets[RoleSeedling] == "" {
		block("neither a Customer ID nor a seedling key is set: the sensor would have no license")
	}
	if o.Secrets[RoleCommunity] == "" || o.Values[RoleFleetServer] == "" {
		block("the Fleet Manager address and community string are both needed for the sensor to join Fleet Manager")
	}

	// Host, datastore, networks, folder.
	hi, err := s.findHost(ctx, o.Host)
	if err != nil {
		return nil, err
	}
	p.hostID, p.poolID = hi.ref.Value, hi.pool.Value
	if hi.state != string(types.HostSystemConnectionStateConnected) {
		block("ESXi host %s is %s", o.Host, hi.state)
	}
	if hi.maintenance {
		block("ESXi host %s is in maintenance mode", o.Host)
	}
	if name, ref, ok := lookupFold(hi.datastores, o.Datastore); ok {
		ds, err := s.Datastore(ctx, ref.Value)
		if err != nil {
			return nil, err
		}
		p.Datastore = ds
		var need int64
		for _, d := range p.DisksGB {
			need += d
		}
		need += int64(p.MemoryMB / 1024) // swap file
		switch {
		case !ds.Writable:
			block("datastore %s is not accessible", name)
		case o.Thick && ds.FreeGB < need:
			block("datastore %s has %d GB free; thick disks need about %d GB", name, ds.FreeGB, need)
		case ds.FreeGB < need:
			warn("datastore %s has %d GB free, less than the %d GB the thin disks can grow to", name, ds.FreeGB, need)
		}
	} else {
		block("ESXi host %s has no datastore %q; its datastores: %s", o.Host, o.Datastore, strings.Join(sortedKeys(hi.datastores), ", "))
	}
	nets := hi.networks
	if len(nets) == 0 {
		// Some vCenter roles hide the host's network list; fall back to
		// the network inventory, which the deploy itself resolves against.
		all, err := s.containerNames(ctx, "Network")
		if err != nil {
			return nil, fmt.Errorf("listing networks: %w", err)
		}
		nets = all
		warn("vCenter returned %d networks for ESXi host %s (names for %d), so the port groups were looked up in the whole inventory; check they exist on that host", hi.networkRefs, o.Host, len(hi.networks))
	}
	for _, n := range []struct{ ovf, pg string }{{OVFMgmtNetwork, o.MgmtNetwork}, {OVFMonitorNetwork, o.MonitorNetwork}} {
		if !contains(p.ovf.Networks, n.ovf) {
			block("image %s has no OVF network %q (networks: %s)", img.Name, n.ovf, strings.Join(p.ovf.Networks, ", "))
			continue
		}
		if n.pg == "" {
			block("a port group for %q is required", n.ovf)
			continue
		}
		name, ref, ok := lookupFold(nets, n.pg)
		if !ok {
			block("no port group %q for ESXi host %s; port groups: %s", n.pg, o.Host, strings.Join(sortedKeys(nets), ", "))
			continue
		}
		p.Networks = append(p.Networks, NetworkMapping{OVF: n.ovf, PortGroup: name, ID: ref.Value})
	}
	if len(p.Networks) == 2 && p.Networks[0].ID == p.Networks[1].ID {
		warn("management and monitoring use the same port group %s", p.Networks[0].PortGroup)
	}

	folderPath := o.Folder
	if folderPath == "" || !strings.HasPrefix(folderPath, "/") {
		folderPath = strings.TrimSuffix("/"+hi.dc.Name+"/vm/"+folderPath, "/")
	}
	p.Folder = folderPath
	if f, err := s.Finder.Folder(ctx, folderPath); err != nil {
		block("no VM folder %s", folderPath)
	} else {
		p.folderID = f.Reference().Value
	}

	vms, err := s.containerNames(ctx, "VirtualMachine")
	if err != nil {
		return nil, fmt.Errorf("listing VMs: %w", err)
	}
	if _, ok := vms[o.Name]; ok {
		block("a VM named %s already exists", o.Name)
	}
	if ip := o.Values[RoleAddress]; ip != "" {
		if other, err := s.vmWithIP(ctx, ip); err == nil && other != "" {
			block("VM %s already reports the address %s", other, ip)
		}
	}

	p.Steps = []string{
		fmt.Sprintf("deploy %s from %s/%s to ESXi host %s, datastore %s (%s disks), folder %s", o.Name, o.Library, img.Name, o.Host, p.Datastore.Name, p.Provisioning, p.Folder),
		"map " + mappingText(p.Networks) + " and set the vApp properties (secrets from the secret store)",
	}
	if p.CPUs != p.imageCPUs || p.MemoryMB != p.imageMemMB {
		p.Steps = append(p.Steps, fmt.Sprintf("resize to %d vCPU / %d GB", p.CPUs, p.MemoryMB/1024))
	}
	if o.PowerOn {
		p.Steps = append(p.Steps, "power on")
	}
	return p, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func mappingText(n []NetworkMapping) string {
	var parts []string
	for _, m := range n {
		parts = append(parts, fmt.Sprintf("%q→%s", m.OVF, m.PortGroup))
	}
	return strings.Join(parts, ", ")
}

func propertyKeys(o *OVF) []string {
	var out []string
	for _, p := range o.Properties {
		out = append(out, p.Key)
	}
	return out
}

// vmWithIP returns the name of a VM whose guest reports ip, or "".
func (s *Session) vmWithIP(ctx context.Context, ip string) (string, error) {
	v, err := view.NewManager(s.Vim).CreateContainerView(ctx, s.Vim.ServiceContent.RootFolder, []string{"VirtualMachine"}, true)
	if err != nil {
		return "", err
	}
	defer func() { _ = v.Destroy(context.Background()) }()
	var vms []mo.VirtualMachine
	if err := v.Retrieve(ctx, []string{"VirtualMachine"}, []string{"name", "guest.ipAddress", "guest.net"}, &vms); err != nil {
		return "", err
	}
	for _, vm := range vms {
		if vm.Guest == nil {
			continue
		}
		if vm.Guest.IpAddress == ip {
			return vm.Name, nil
		}
		for _, n := range vm.Guest.Net {
			if contains(n.IpAddress, ip) {
				return vm.Name, nil
			}
		}
	}
	return "", nil
}

// DeployResult is what a deploy did.
type DeployResult struct {
	VM        string   `json:"vm,omitempty"`
	Done      []string `json:"done"`
	PoweredOn bool     `json:"powered_on"`
}

// Deploy creates, sizes and (if planned) powers on the VM. On an error
// after the VM exists, the VM is left for inspection and named in the
// result.
func (s *Session) Deploy(ctx context.Context, p *DeployPlan, annotation string) (*DeployResult, error) {
	if len(p.Blockers) > 0 {
		return nil, errors.New("the plan has blockers")
	}
	res := &DeployResult{}
	var props []vcenter.Property
	for _, k := range sortedKeys(p.props) {
		props = append(props, vcenter.Property{ID: k, Value: p.props[k]})
	}
	var nets []vcenter.NetworkMapping
	for _, n := range p.Networks {
		nets = append(nets, vcenter.NetworkMapping{Key: n.OVF, Value: n.ID})
	}
	ref, err := vcenter.NewManager(s.Rest).DeployLibraryItem(ctx, p.Image.ID, vcenter.Deploy{
		DeploymentSpec: vcenter.DeploymentSpec{
			Name: p.Name,
			// vCenter 6.7 rejects a spec without this field (omitempty drops
			// false). The preview says when an image has a EULA to accept.
			AcceptAllEULA:       true,
			Annotation:          annotation,
			NetworkMappings:     nets,
			StorageProvisioning: p.Provisioning,
			DefaultDatastoreID:  p.Datastore.ID,
			AdditionalParams: []vcenter.AdditionalParams{{
				Class: vcenter.ClassPropertyParams, Type: vcenter.TypePropertyParams, Properties: props,
			}},
		},
		Target: vcenter.Target{ResourcePoolID: p.poolID, HostID: p.hostID, FolderID: p.folderID},
	})
	if err != nil {
		return res, fmt.Errorf("deploying %s: %w", p.Name, err)
	}
	res.VM = ref.Value
	res.Done = append(res.Done, "deployed "+p.Name+" ("+ref.Value+")")
	vm := object.NewVirtualMachine(s.Vim, *ref)
	if p.CPUs != p.imageCPUs || p.MemoryMB != p.imageMemMB {
		task, err := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{NumCPUs: int32(p.CPUs), MemoryMB: int64(p.MemoryMB)})
		if err == nil {
			err = task.Wait(ctx)
		}
		if err != nil {
			return res, fmt.Errorf("resizing %s: %w", p.Name, err)
		}
		res.Done = append(res.Done, fmt.Sprintf("resized to %d vCPU / %d GB", p.CPUs, p.MemoryMB/1024))
	}
	if p.PowerOn {
		task, err := vm.PowerOn(ctx)
		if err == nil {
			err = task.Wait(ctx)
		}
		if err != nil {
			return res, fmt.Errorf("powering on %s: %w", p.Name, err)
		}
		res.PoweredOn = true
		res.Done = append(res.Done, "powered on")
	}
	return res, nil
}

// VMStatus is what vCenter knows about a deployed sensor VM.
type VMStatus struct {
	Name        string     `json:"name"`
	ID          string     `json:"id"`
	Power       string     `json:"power"`
	BootTime    *time.Time `json:"boot_time,omitempty"`
	Tools       string     `json:"guest_tools,omitempty"`
	Heartbeat   string     `json:"guest_heartbeat,omitempty"`
	GuestIPs    []string   `json:"guest_ips,omitempty"`
	Host        string     `json:"esxi_host,omitempty"`
	Annotation  string     `json:"annotation,omitempty"`
	OverallStat string     `json:"overall_status,omitempty"`
}

// FindVM returns a VM's status by name.
func (s *Session) FindVM(ctx context.Context, name string) (*VMStatus, error) {
	vms, err := s.containerNames(ctx, "VirtualMachine")
	if err != nil {
		return nil, err
	}
	ref, ok := vms[name]
	if !ok {
		return nil, fmt.Errorf("no VM named %q", name)
	}
	var vm mo.VirtualMachine
	if err := property.DefaultCollector(s.Vim).RetrieveOne(ctx, ref, []string{"name", "runtime", "guest", "guestHeartbeatStatus", "config.annotation", "overallStatus"}, &vm); err != nil {
		return nil, err
	}
	st := &VMStatus{Name: vm.Name, ID: ref.Value, Power: string(vm.Runtime.PowerState), BootTime: vm.Runtime.BootTime,
		Heartbeat: string(vm.GuestHeartbeatStatus), OverallStat: string(vm.OverallStatus)}
	if vm.Config != nil {
		st.Annotation = vm.Config.Annotation
	}
	if vm.Guest != nil {
		st.Tools = vm.Guest.ToolsRunningStatus
		// The primary address first: sensors also report container
		// bridge addresses.
		if ip := net.ParseIP(vm.Guest.IpAddress); ip != nil && ip.To4() != nil {
			st.GuestIPs = append(st.GuestIPs, vm.Guest.IpAddress)
		}
		for _, n := range vm.Guest.Net {
			for _, a := range n.IpAddress {
				if ip := net.ParseIP(a); ip != nil && ip.To4() != nil && !contains(st.GuestIPs, a) {
					st.GuestIPs = append(st.GuestIPs, a)
				}
			}
		}
	}
	if vm.Runtime.Host != nil {
		if n, err := s.names(ctx, []types.ManagedObjectReference{*vm.Runtime.Host}); err == nil {
			for k := range n {
				st.Host = k
			}
		}
	}
	return st, nil
}
