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
)

// clearSecrets empties a deployed sensor's secret vApp properties once it
// has joined Fleet Manager and has its own license. A running VM is shut
// down from the guest, cleared and powered on again through vCenter (vCenter
// may refuse vApp changes on a running VM, and the guest only sees the new
// values at the next vCenter power-on); a VM that is off stays off.
func (d *Deps) clearSecrets(ctx context.Context, req *mcp.CallToolRequest, a deployArgs) (*mcp.CallToolResult, any, error) {
	name := strings.TrimSpace(a.Name)
	if name == "" {
		return nil, nil, errors.New("clear_secrets needs name (the VM name)")
	}
	c, err := d.conn(a.Fleet)
	if err != nil {
		return nil, nil, err
	}
	sess, err := d.vsphereSession(ctx, a.VSphere, true)
	if err != nil {
		return nil, nil, err
	}
	defer sess.Close()
	vm, err := sess.SensorVMByName(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]any{"vsphere": sess.Endpoint.Name, "fleet": c.Name, "vm": vm}
	if len(vm.SecretsSet) == 0 {
		out["next"] = "Nothing to clear: the VM's secret vApp properties are already empty."
		res, err := jsonResult(out)
		return res, nil, err
	}

	// The sensor must already be in Fleet Manager with its own license:
	// it reads the properties on first boot only, so after that the
	// values are no longer needed.
	addr := vm.Address
	if addr == "" && a.IP != "" {
		if p, _, err := net.ParseCIDR(a.IP); err == nil {
			addr = p.String()
		} else if p := net.ParseIP(a.IP); p != nil {
			addr = p.String()
		}
	}
	if addr == "" {
		if st, err := sess.FindVM(ctx, name); err == nil && len(st.GuestIPs) > 0 {
			addr = st.GuestIPs[0]
		}
	}
	var blockers, steps []string
	var uid string
	switch rec, err := d.sensorByIP(ctx, c, addr); {
	case addr == "":
		blockers = append(blockers, "the sensor's management address is unknown (DHCP and the VM is off); pass ip")
	case err != nil:
		return nil, nil, err
	case rec == nil:
		blockers = append(blockers, fmt.Sprintf("Fleet Manager %s has no sensor at %s: clear the properties only after the sensor has joined", c.Name, addr))
	default:
		uid = fmt.Sprint(rec["uid"])
		det := d.joinedDetail(ctx, c, rec)
		out["fleet_sensor"] = det
		lic, _ := det["sensor_license"].(map[string]any)
		switch {
		case det["detail_error"] != nil:
			blockers = append(blockers, "Fleet Manager has not finished reading the sensor's state; try again in a few minutes")
		case lic["active"] != true:
			blockers = append(blockers, "the sensor does not have its own license yet; clearing the Customer ID or seedling key now could keep it from getting one")
		}
	}
	running := vm.Power == "poweredOn"
	if running {
		steps = append(steps, "shut down the guest (the sensor stops capturing until it is back, usually a few minutes; it is never forced off)")
	}
	steps = append(steps, "clear the vApp properties "+strings.Join(vm.SecretsSet, ", "))
	if running {
		steps = append(steps, "power on through vCenter", fmt.Sprintf("wait for the sensor to reconnect to Fleet Manager %s", c.Name))
	}
	token := ConfirmToken(sess.Endpoint.Name+"|"+c.Name, "fm_vsensor_deploy/clear_secrets", vm.ID, vm.SecretsSet, vm.Power, uid, len(blockers))
	if a.ConfirmToken == "" {
		out["preview"] = true
		out["steps"] = steps
		if len(blockers) > 0 {
			out["blockers"] = blockers
			out["next"] = "Resolve the blockers first; nothing was changed."
		} else {
			out["confirm_token"] = issueToken(token)
			out["next"] = "Show the steps to the user. After the user approves, call fm_vsensor_deploy again with the same arguments plus confirm_token."
		}
		notes := []string{"A sensor reads its vApp properties on first boot only; once it has joined Fleet Manager and has its own license, the values are only a copy of secrets that vCenter users can read in the VM's settings."}
		if !running {
			notes = append(notes, "The VM is off and stays off; power it on from vCenter when wanted.")
		}
		res, err := jsonResult(out, notes...)
		return res, nil, err
	}
	if a.ConfirmToken != token {
		return nil, nil, errors.New("confirm_token does not match: the VM, its power state or its properties changed since the preview; preview again")
	}
	if err := redeemToken(token); err != nil {
		return nil, nil, err
	}

	var done []string
	runErr := func() error {
		if running {
			if err := sess.ShutdownGuest(ctx, vm, 10*time.Minute); err != nil {
				return err
			}
			done = append(done, "guest shut down")
		}
		if err := sess.ClearSecrets(ctx, vm); err != nil {
			return err
		}
		// Read back: vCenter reports success for edits it ignores.
		after, err := sess.SensorVMByName(ctx, vm.Name)
		if err != nil {
			return fmt.Errorf("reading the properties back: %w", err)
		}
		if len(after.SecretsSet) > 0 {
			return fmt.Errorf("vCenter still holds values for %s after clearing", strings.Join(after.SecretsSet, ", "))
		}
		done = append(done, "cleared "+strings.Join(vm.SecretsSet, ", "))
		if running {
			if err := sess.PowerOn(ctx, vm); err != nil {
				return err
			}
			done = append(done, "powered on through vCenter")
		}
		return nil
	}()
	rec := audit.Record{Fleet: "vsphere:" + sess.Endpoint.Name, User: sess.Endpoint.Username, Tool: "fm_vsensor_deploy/clear_secrets",
		Body: map[string]any{"vm": vm.Name, "cleared": vm.SecretsSet, "fleet": c.Name, "sensor": uid, "done": done}, Token: token}
	if runErr != nil {
		rec.Error = runErr.Error()
	}
	auditErr := d.Audit.Write(rec)

	res := map[string]any{"executed": runErr == nil, "vsphere": sess.Endpoint.Name, "fleet": c.Name, "vm": vm.Name, "done": done}
	var notes []string
	if auditErr != nil {
		notes = append(notes, "WARNING: audit log write failed: "+auditErr.Error())
	}
	if runErr != nil {
		res["error"] = runErr.Error()
		res["next"] = "Check the VM in vCenter: the steps in done finished, the rest did not. Power it on from vCenter if it is off and should run."
		r, err := jsonResult(res, notes...)
		if r != nil {
			r.IsError = true
		}
		return r, nil, err
	}
	if running {
		wait := a.WaitMinutes
		if wait <= 0 {
			wait = 15
		}
		if wait > maxWaitMinutes {
			wait = maxWaitMinutes
		}
		res["reconnect"] = d.waitReconnect(ctx, req, c, uid, time.Now(), time.Duration(wait)*time.Minute)
	}
	r, err := jsonResult(res, notes...)
	return r, nil, err
}

// waitReconnect waits until the sensor pings Fleet Manager again after
// since, then reports its connection and license.
func (d *Deps) waitReconnect(ctx context.Context, req *mcp.CallToolRequest, c *fleets.Conn, uid string, since time.Time, limit time.Duration) map[string]any {
	start := time.Now()
	notify := deployProgress(ctx, req)
	for {
		cat, err := d.catalog(ctx, c)
		if err == nil {
			for _, s := range cat {
				if fmt.Sprint(s["uid"]) != uid {
					continue
				}
				ping, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(s["ping.last"]))
				if s["fleet.connected"] == true && ping.After(since) {
					out := d.joinedDetail(ctx, c, s)
					out["reconnected"] = true
					out["after"] = time.Since(start).Round(time.Second).String()
					return out
				}
			}
		}
		if time.Since(start) > limit {
			return map[string]any{"reconnected": false, "note": fmt.Sprintf("the sensor had not pinged Fleet Manager %s %s after power-on; check with fm_vsensor_deploy status=true", c.Name, limit)}
		}
		if notify != nil {
			notify(time.Since(start), limit)
		}
		select {
		case <-ctx.Done():
			return map[string]any{"reconnected": false, "note": ctx.Err().Error()}
		case <-time.After(15 * time.Second):
		}
	}
}
