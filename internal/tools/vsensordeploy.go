package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlagermann/fleet-mcp/internal/audit"
	"github.com/jlagermann/fleet-mcp/internal/fleets"
	"github.com/jlagermann/fleet-mcp/internal/jsonview"
	"github.com/jlagermann/fleet-mcp/internal/secrets"
	"github.com/jlagermann/fleet-mcp/internal/spec"
	"github.com/jlagermann/fleet-mcp/internal/vsphere"
)

// deployArgs are fm_vsensor_deploy's arguments.
type deployArgs struct {
	vsphereTarget
	target
	Library        string   `json:"library,omitempty" jsonschema:"content library holding the image (default: library in vsphere.json)"`
	Image          string   `json:"image,omitempty" jsonschema:"image name or ID from fm_vsensor_images; ask the user which one"`
	Name           string   `json:"name" jsonschema:"name of the new VM in vCenter"`
	ESXiHost       string   `json:"esxi_host,omitempty" jsonschema:"ESXi host to run the VM, as named in vCenter"`
	Datastore      string   `json:"datastore,omitempty" jsonschema:"datastore for the VM's disks"`
	Folder         string   `json:"folder,omitempty" jsonschema:"VM folder (absolute inventory path, or relative to the datacenter's VM folder; default: the datacenter's VM folder)"`
	MgmtNetwork    string   `json:"mgmt_network,omitempty" jsonschema:"port group for the management interface (OVF network \"VM Network\")"`
	MonitorNetwork string   `json:"monitor_network,omitempty" jsonschema:"port group for the monitoring interface (OVF network \"Monitoring Network\"), usually a promiscuous or mirror port group"`
	IP             string   `json:"ip,omitempty" jsonschema:"static management IPv4 address with prefix, e.g. 10.1.2.3/24; omit for DHCP"`
	Gateway        string   `json:"gateway,omitempty" jsonschema:"default gateway (with ip)"`
	DNS            []string `json:"dns,omitempty" jsonschema:"DNS server addresses (with ip)"`
	DNSSearch      string   `json:"dns_search,omitempty" jsonschema:"DNS search domain (optional)"`
	FleetServer    string   `json:"fleet_server,omitempty" jsonschema:"address the sensor uses to reach Fleet Manager (default: the host in the Fleet Manager's URL); use it when sensors reach Fleet Manager by another name or address"`
	License        string   `json:"license,omitempty" jsonschema:"customer_id (online: the sensor downloads its license from Corelight; most customers) or seedling (offline seedling key); always ask the user"`
	CPUs           int      `json:"cpus,omitempty" jsonschema:"vCPUs (default: the image's)"`
	MemoryGB       int      `json:"memory_gb,omitempty" jsonschema:"memory in GB (default: the image's)"`
	ThickDisks     bool     `json:"thick_disks,omitempty" jsonschema:"eager-zeroed thick disks (default thin)"`
	FedRAMP        bool     `json:"fedramp,omitempty" jsonschema:"enable FedRAMP deployment mode (images that have the property)"`
	NoPowerOn      bool     `json:"no_power_on,omitempty" jsonschema:"deploy but leave the VM off"`
	ClearSecrets   bool     `json:"clear_secrets,omitempty" jsonschema:"after the sensor has joined Fleet Manager and has its own license: empty its secret vApp properties (community string, Customer ID, seedling key) so vCenter users cannot read them; a running VM is shut down from the guest, cleared and powered on again (preview, then confirm); needs name"`
	Status         bool     `json:"status,omitempty" jsonschema:"only report on a deployed sensor (read-only): the VM, whether it joined Fleet Manager, its license and any upgrade; needs name"`
	WaitMinutes    int      `json:"wait_minutes,omitempty" jsonschema:"how long the confirmed call waits for the sensor to join Fleet Manager (default 20, max 25); with status, how long to wait for it to join (default 0)"`
	ConfirmToken   string   `json:"confirm_token,omitempty" jsonschema:"the confirm_token from this deploy's preview; when it matches, the deploy starts"`
}

const deployAnnotationPrefix = "Corelight sensor deployed by fleet-mcp"

func registerVSensorDeploy(s *mcp.Server, d *Deps) {
	t, f := true, false
	mcp.AddTool(s, &mcp.Tool{
		Name: "fm_vsensor_deploy",
		Description: guideFirst("deploy-virtual-sensor") + "Deploy a Corelight virtual sensor on VMware from a content library image and have it join a Fleet Manager. " +
			"Ask the user which image (fm_vsensor_images) and whether to license with the Customer ID (most customers) or a seedling key. " +
			"The preview checks the image, ESXi host, datastore space, port groups, folder, VM name and address, and shows the vApp property values; the community string comes from the secret store for that Fleet Manager, and the Customer ID or seedling key from " +
			secrets.Command("secret", "set", secrets.CustomerID) + " or " + secrets.Command("secret", "import", secrets.SeedlingKey, "<path>") + ", never the chat. " +
			"The confirmed call deploys, sizes and powers on the VM, then waits for the sensor to join Fleet Manager. status=true follows a deploy afterwards (read-only). clear_secrets=true empties the secret vApp properties once the sensor has joined and is licensed. " +
			"Two steps: call without confirm_token for a preview; after the user approves, call again with the same arguments plus confirm_token.",
		Annotations: &mcp.ToolAnnotations{Title: "Deploy virtual sensor", DestructiveHint: &f, OpenWorldHint: &t},
	}, func(ctx context.Context, req *mcp.CallToolRequest, a deployArgs) (*mcp.CallToolResult, any, error) {
		if a.Status {
			return d.deployStatus(ctx, req, a)
		}
		if a.ClearSecrets {
			return d.clearSecrets(ctx, req, a)
		}
		return d.deploy(ctx, req, a)
	})
}

// deployInputs turns the arguments into deploy options, reading secrets
// from the store. It returns the Fleet Manager connection too.
func (d *Deps) deployInputs(a deployArgs) (vsphere.DeployOptions, *fleets.Conn, error) {
	o := vsphere.DeployOptions{Library: a.Library, Image: a.Image, Name: strings.TrimSpace(a.Name), Host: a.ESXiHost, Datastore: a.Datastore,
		Folder: a.Folder, MgmtNetwork: a.MgmtNetwork, MonitorNetwork: a.MonitorNetwork, CPUs: a.CPUs, MemoryGB: a.MemoryGB,
		Thick: a.ThickDisks, PowerOn: !a.NoPowerOn, Values: map[vsphere.Role]string{}, Secrets: map[vsphere.Role]string{}}
	var missing []string
	for _, m := range []struct{ v, n string }{{a.Image, "image"}, {o.Name, "name"}, {a.ESXiHost, "esxi_host"}, {a.Datastore, "datastore"}, {a.MgmtNetwork, "mgmt_network"}, {a.MonitorNetwork, "monitor_network"}, {a.License, "license"}} {
		if strings.TrimSpace(m.v) == "" {
			missing = append(missing, m.n)
		}
	}
	if len(missing) > 0 {
		return o, nil, fmt.Errorf("missing: %s (ask the user; fm_vsensor_images lists the images)", strings.Join(missing, ", "))
	}

	if a.IP != "" {
		ip, n, err := net.ParseCIDR(a.IP)
		if err != nil || ip.To4() == nil {
			return o, nil, fmt.Errorf("ip %q must be an IPv4 address with prefix, e.g. 10.1.2.3/24", a.IP)
		}
		bits, _ := n.Mask.Size()
		gw := net.ParseIP(a.Gateway)
		switch {
		case gw == nil || gw.To4() == nil:
			return o, nil, errors.New("a static ip needs gateway (an IPv4 address)")
		case !n.Contains(gw):
			return o, nil, fmt.Errorf("gateway %s is not in %s", a.Gateway, n)
		case len(a.DNS) == 0:
			return o, nil, errors.New("a static ip needs dns (one or more DNS server addresses)")
		}
		for _, s := range a.DNS {
			if p := net.ParseIP(s); p == nil || p.To4() == nil {
				return o, nil, fmt.Errorf("dns server %q is not an IPv4 address", s)
			}
		}
		o.Values[vsphere.RoleAddress] = ip.String()
		o.Values[vsphere.RoleNetmask] = vsphere.Netmask(bits)
		o.Values[vsphere.RoleGateway] = gw.String()
		o.Values[vsphere.RoleDNS] = strings.Join(a.DNS, ",")
		o.Values[vsphere.RoleDNSSearch] = a.DNSSearch
	} else if a.Gateway != "" || len(a.DNS) > 0 {
		return o, nil, errors.New("gateway and dns go with a static ip; omit all three for DHCP")
	}
	o.Values[vsphere.RoleFedRAMP] = "False"
	if a.FedRAMP {
		o.Values[vsphere.RoleFedRAMP] = "True"
	}

	c, err := d.conn(a.Fleet)
	if err != nil {
		return o, nil, err
	}
	fmHost := hostOf(c.URL)
	o.Values[vsphere.RoleFleetServer] = fmHost
	if a.FleetServer != "" {
		o.Values[vsphere.RoleFleetServer] = a.FleetServer
	}
	cs, err := d.Secrets.GetString(fmHost, secrets.CommunityString)
	if err != nil {
		return o, nil, fmt.Errorf("the community string of Fleet Manager %s is not stored: the user sets it (the value in Fleet Manager under messaging.community-string) with %s", c.Name, secrets.Command("secret", "set", secrets.CommunityString, "-host", fmHost))
	}
	o.Secrets[vsphere.RoleCommunity] = strings.TrimSpace(cs)

	switch a.License {
	case "customer_id":
		v, err := d.Secrets.GetString("", secrets.CustomerID)
		if err != nil {
			return o, nil, fmt.Errorf("the Customer ID is not stored: the user sets it with %s", secrets.Command("secret", "set", secrets.CustomerID))
		}
		o.Secrets[vsphere.RoleCustomerID] = strings.TrimSpace(v)
	case "seedling":
		v, err := d.Secrets.GetString("", secrets.SeedlingKey)
		if err != nil {
			return o, nil, fmt.Errorf("the seedling key is not stored: the user imports it with %s", secrets.Command("secret", "import", secrets.SeedlingKey, "<path>"))
		}
		o.Secrets[vsphere.RoleSeedling] = strings.Join(strings.Fields(v), "")
	default:
		return o, nil, errors.New("license must be customer_id or seedling; ask the user")
	}
	return o, c, nil
}

func (d *Deps) deploy(ctx context.Context, req *mcp.CallToolRequest, a deployArgs) (*mcp.CallToolResult, any, error) {
	o, c, err := d.deployInputs(a)
	if err != nil {
		return nil, nil, err
	}
	sess, err := d.vsphereSession(ctx, a.VSphere, true)
	if err != nil {
		return nil, nil, err
	}
	defer sess.Close()
	if o.Library == "" {
		o.Library = sess.Endpoint.Library
	}
	if o.Library == "" {
		return nil, nil, errors.New("name the library holding the image")
	}
	plan, err := sess.PlanDeploy(ctx, o)
	if err != nil {
		return nil, nil, err
	}

	// Fleet Manager side: is a sensor already there at this address, and
	// is Fleet Manager at or ahead of the image?
	fm := map[string]any{"fleet": c.Name, "fleet_server": o.Values[vsphere.RoleFleetServer], "license": a.License}
	if ip := o.Values[vsphere.RoleAddress]; ip != "" {
		if s, err := d.sensorByIP(ctx, c, ip); err == nil && s != nil {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("Fleet Manager %s already has a sensor at %s (%v, uid %v); the new sensor joins as another record", c.Name, ip, s["name"], s["uid"]))
		}
	}
	if v := d.fmVersion(ctx, c); v != "" {
		fm["fleet_manager_version"] = v
		if plan.Image.Version != "" && vsphere.CompareVersions(v, plan.Image.Version) < 0 {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("Fleet Manager %s is %s, older than the image (%s); the sensor still joins, but its newer features may not be supported in Fleet Manager", c.Name, v, plan.Image.Version))
		}
	}
	plan.Steps = append(plan.Steps, fmt.Sprintf("wait for the sensor to join Fleet Manager %s at %s (usually a few minutes after power-on)", c.Name, o.Values[vsphere.RoleFleetServer]))

	token := ConfirmToken(sess.Endpoint.Name+"|"+c.Name, "fm_vsensor_deploy", a.withoutControl(), plan.State())
	notes := []string{
		"After it joins, the sensor upgrades itself if a newer release is available; that can take a few hours and is normal for a new virtual sensor.",
	}
	if a.License == "customer_id" {
		notes = append(notes, "With the Customer ID the sensor downloads its license from Corelight after it joins; if none is available the deploy stalls without an immediate error, so check the license first when it hangs.")
	}
	if a.ConfirmToken == "" {
		out := map[string]any{"preview": true, "plan": plan, "fleet_manager": fm}
		if len(plan.Blockers) > 0 {
			out["next"] = "Resolve the blockers first; nothing can be deployed yet."
		} else {
			out["confirm_token"] = issueToken(token)
			out["next"] = "Show the plan (image and version, VM name, host, datastore, networks, address, Fleet Manager, license method) to the user. After the user approves, call fm_vsensor_deploy again with the same arguments plus confirm_token."
		}
		res, err := jsonResult(out, notes...)
		return res, nil, err
	}
	if a.ConfirmToken != token {
		return nil, nil, errors.New("confirm_token does not match these arguments, or the image, host, networks or a secret changed since the preview; preview again")
	}
	if err := redeemToken(token); err != nil {
		return nil, nil, err
	}

	annotation := fmt.Sprintf("%s from %s (%s) on %s; Fleet Manager %s", deployAnnotationPrefix, plan.Image.Name, plan.Image.Version, time.Now().UTC().Format("2006-01-02"), o.Values[vsphere.RoleFleetServer])
	result, runErr := sess.Deploy(ctx, plan, annotation)

	rec := audit.Record{Fleet: "vsphere:" + sess.Endpoint.Name, User: sess.Endpoint.Username, Tool: "fm_vsensor_deploy",
		Body: map[string]any{"name": plan.Name, "image": plan.Image, "esxi_host": plan.Host, "datastore": plan.Datastore.Name, "folder": plan.Folder,
			"networks": plan.Networks, "cpus": plan.CPUs, "memory_mb": plan.MemoryMB, "properties": plan.Properties, "fleet": c.Name, "license": a.License, "result": result}, Token: token}
	if runErr != nil {
		rec.Error = runErr.Error()
	}
	auditErr := d.Audit.Write(rec)

	out := map[string]any{"executed": runErr == nil, "vsphere": sess.Endpoint.Name, "fleet": c.Name, "result": result}
	if auditErr != nil {
		notes = append(notes, "WARNING: audit log write failed: "+auditErr.Error())
	}
	if runErr != nil {
		out["error"] = runErr.Error()
		if result != nil && result.VM != "" {
			out["next"] = "The VM exists but the deploy did not finish; inspect it in vCenter, then fix it or delete it."
		} else {
			out["next"] = "Nothing was created. Fix the cause and preview again."
		}
		res, err := jsonResult(out, notes...)
		if res != nil {
			res.IsError = true
		}
		return res, nil, err
	}
	if !result.PoweredOn {
		out["next"] = "The VM is deployed and off. Power it on in vCenter, then follow it with fm_vsensor_deploy status=true name=" + plan.Name + "."
		res, err := jsonResult(out, notes...)
		return res, nil, err
	}

	wait := a.WaitMinutes
	if wait <= 0 {
		wait = 20
	}
	if wait > maxWaitMinutes {
		wait = maxWaitMinutes
	}
	st := d.followSensor(ctx, req, sess, c, plan.Name, o.Values[vsphere.RoleAddress], time.Duration(wait)*time.Minute)
	out["sensor"] = st
	out["next"] = statusNext(st, plan.Name, a.License)
	res, err := jsonResult(out, notes...)
	return res, nil, err
}

// withoutControl drops the arguments that do not describe the deploy.
func (a deployArgs) withoutControl() deployArgs {
	a.ConfirmToken, a.WaitMinutes, a.Status = "", 0, false
	return a
}

func (d *Deps) deployStatus(ctx context.Context, req *mcp.CallToolRequest, a deployArgs) (*mcp.CallToolResult, any, error) {
	if strings.TrimSpace(a.Name) == "" {
		return nil, nil, errors.New("status needs name (the VM name)")
	}
	c, err := d.conn(a.Fleet)
	if err != nil {
		return nil, nil, err
	}
	sess, err := d.vsphereSession(ctx, a.VSphere, false)
	if err != nil {
		return nil, nil, err
	}
	defer sess.Close()
	ip := ""
	if a.IP != "" {
		if p, _, err := net.ParseCIDR(a.IP); err == nil {
			ip = p.String()
		} else if p := net.ParseIP(a.IP); p != nil {
			ip = p.String()
		}
	}
	wait := a.WaitMinutes
	if wait > maxWaitMinutes {
		wait = maxWaitMinutes
	}
	st := d.followSensor(ctx, req, sess, c, strings.TrimSpace(a.Name), ip, time.Duration(wait)*time.Minute)
	out := map[string]any{"vsphere": sess.Endpoint.Name, "fleet": c.Name, "sensor": st, "next": statusNext(st, a.Name, a.License)}
	res, err := jsonResult(out)
	return res, nil, err
}

// followSensor reports a deployed sensor's VM and Fleet Manager state,
// waiting up to limit for it to join Fleet Manager.
func (d *Deps) followSensor(ctx context.Context, req *mcp.CallToolRequest, sess *vsphere.Session, c *fleets.Conn, name, ip string, limit time.Duration) map[string]any {
	start := time.Now()
	deadline := start.Add(limit)
	notify := deployProgress(ctx, req)
	for {
		out := map[string]any{}
		vm, err := sess.FindVM(ctx, name)
		if err != nil {
			out["vm_error"] = err.Error()
		} else {
			out["vm"] = vm
			if vm.Annotation != "" && !strings.HasPrefix(vm.Annotation, deployAnnotationPrefix) {
				out["vm_note"] = "this VM was not deployed by fleet-mcp"
			}
		}
		addr := ip
		if addr == "" && vm != nil && len(vm.GuestIPs) > 0 {
			addr = vm.GuestIPs[0]
		}
		out["address"] = addr
		var joined map[string]any
		if addr != "" {
			if s, err := d.sensorByIP(ctx, c, addr); err != nil {
				out["fleet_error"] = err.Error()
			} else if s != nil {
				joined = d.joinedDetail(ctx, c, s)
			}
		}
		out["joined"] = joined != nil
		if joined != nil {
			out["fleet_sensor"] = joined
		}
		if vm != nil && vm.BootTime != nil {
			out["minutes_since_boot"] = int(time.Since(*vm.BootTime).Minutes())
		}
		ready := joined != nil && joined["detail_error"] == nil
		if ready || time.Now().After(deadline) || vm == nil || vm.Power != "poweredOn" {
			return out
		}
		if notify != nil {
			notify(time.Since(start), limit)
		}
		select {
		case <-ctx.Done():
			out["note"] = ctx.Err().Error()
			return out
		case <-time.After(15 * time.Second):
		}
	}
}

// sensorByIP finds the catalog record whose management address is ip.
func (d *Deps) sensorByIP(ctx context.Context, c *fleets.Conn, ip string) (map[string]any, error) {
	cat, err := d.catalog(ctx, c)
	if err != nil {
		return nil, err
	}
	for _, s := range cat {
		if fmt.Sprint(jsonview.Lookup(s["extendedinformation.status"], "/network.address.v4")) == ip {
			return s, nil
		}
	}
	return nil, nil
}

// joinedDetail summarises a joined sensor: connection, version, upgrade
// and license state.
func (d *Deps) joinedDetail(ctx context.Context, c *fleets.Conn, s map[string]any) map[string]any {
	out := sensorSummary(s)
	uid := fmt.Sprint(s["uid"])
	v, err := d.getDecoded(ctx, c, pathCatalog+"/"+uid, nil)
	if err != nil {
		out["detail_error"] = err.Error()
		return out
	}
	lic := map[string]any{"active": false}
	for _, l := range asList(jsonview.Lookup(v, "/information/licenses")) {
		m, ok := l.(map[string]any)
		if !ok || m["name"] != "sensor" {
			continue
		}
		// A new virtual sensor starts on a built-in default license
		// (uuid DEFAULT, short-lived) until it receives its own.
		def := m["uuid"] == "DEFAULT"
		lic = map[string]any{"active": m["active"] == true && !def, "default": def, "end": m["end"]}
	}
	out["sensor_license"] = lic
	return out
}

// statusNext says what to do next from a followSensor result.
func statusNext(st map[string]any, name, license string) string {
	follow := "fm_vsensor_deploy status=true name=" + name
	vm, _ := st["vm"].(*vsphere.VMStatus)
	switch {
	case vm == nil:
		return "The VM was not found in vCenter."
	case vm.Power != "poweredOn":
		return "The VM is " + vm.Power + "; power it on in vCenter, then " + follow + "."
	case st["joined"] != true:
		mins, _ := st["minutes_since_boot"].(int)
		if mins < 15 {
			return "The sensor has not joined Fleet Manager yet; first boot takes a few minutes. Check again with " + follow + "."
		}
		hint := "Check, in order: the VM console in vCenter (first-boot errors"
		if license == "customer_id" {
			hint += ", including a failed license download"
		}
		return "The sensor has not joined Fleet Manager after " + fmt.Sprint(mins) + " minutes. " + hint + "), the management address and gateway, that the sensor can reach Fleet Manager on TCP 1443, and the community string."
	}
	fs, _ := st["fleet_sensor"].(map[string]any)
	lic, ok := fs["sensor_license"].(map[string]any)
	if !ok {
		return "The sensor joined Fleet Manager, which is still collecting its state (license, services); check again in a few minutes with " + follow + "."
	}
	if fs["connected"] == false {
		if mins, ok := st["minutes_since_boot"].(int); ok && mins < 15 {
			return "Fleet Manager knows the sensor but it has not reconnected since the VM started " + fmt.Sprint(mins) + " minutes ago; booting takes a few minutes. Its license and services show once it is connected. Check again with " + follow + "."
		}
		return "The sensor is disconnected from Fleet Manager. After a first boot that is usually its self-upgrade (can take a few hours); otherwise check the VM console, the network path to Fleet Manager on TCP 1443, and fm_sensor_diagnose. Follow with " + follow + "."
	}
	if lic["active"] != true {
		if lic["default"] == true && license == "customer_id" {
			return "The sensor joined and runs on its built-in default license (it expires soon) until it downloads its own with the Customer ID, which took about 25 minutes on a lab sensor. If it still shows the default license after an hour, check that a sensor license is available in your Corelight account. Follow with " + follow + "."
		}
		if license == "customer_id" {
			return "The sensor joined but has no active sensor license yet. It downloads one with the Customer ID after joining; if it stays without one, check that a license is available in your Corelight account. Follow with " + follow + "."
		}
		return "The sensor joined but has no active sensor license; check the seedling key."
	}
	return "The sensor is in Fleet Manager and licensed. Next: put it in a group with a policy (fm_group_manage), give it a name, push content, and check it with fm_sensor_diagnose. It may still upgrade itself to a newer release."
}

// fmVersion returns Fleet Manager's version, or "".
func (d *Deps) fmVersion(ctx context.Context, c *fleets.Conn) string {
	v, err := spec.Version(ctx, c.Client)
	if err != nil {
		return ""
	}
	return v
}

// deployProgress reports the wait as MCP progress.
func deployProgress(ctx context.Context, req *mcp.CallToolRequest) func(elapsed, limit time.Duration) {
	if req == nil || req.Session == nil || req.Params == nil {
		return nil
	}
	tok := req.Params.GetProgressToken()
	if tok == nil {
		return nil
	}
	return func(elapsed, limit time.Duration) {
		_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: tok, Progress: elapsed.Seconds(), Total: limit.Seconds(),
			Message: fmt.Sprintf("waiting for the sensor to join Fleet Manager (%s)", elapsed.Round(time.Second))})
	}
}
