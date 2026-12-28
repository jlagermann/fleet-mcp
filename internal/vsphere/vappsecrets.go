package vsphere

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

// SensorVM is a deployed sensor VM's power state and vApp properties:
// non-secret values by key, and which secret properties hold a value.
type SensorVM struct {
	Name  string `json:"name"`
	ID    string `json:"id"`
	Power string `json:"power"`
	// Values are the non-secret vApp property values.
	Values map[string]string `json:"properties"`
	// SecretsSet lists the secret properties that still hold a value.
	SecretsSet []string `json:"secrets_set"`
	// Address is the static management address from the properties.
	Address string `json:"address,omitempty"`

	ref     types.ManagedObjectReference
	secrets []types.VAppPropertyInfo
}

// secretKeys are the property keys of the secret roles, across versions.
func secretKeys() map[string]bool {
	out := map[string]bool{}
	for r := range secretRoles {
		for _, k := range roleKeys[r] {
			out[k] = true
		}
	}
	return out
}

// ErrNotSensorVM means a VM has none of the Corelight vApp properties.
var ErrNotSensorVM = errors.New("the VM has no Corelight vApp properties (Corelight_Fleet_Server); it is not a Corelight virtual sensor deployed from an image")

// SensorVMByName reads a sensor VM's vApp properties.
func (s *Session) SensorVMByName(ctx context.Context, name string) (*SensorVM, error) {
	vms, err := s.containerNames(ctx, "VirtualMachine")
	if err != nil {
		return nil, err
	}
	ref, ok := vms[name]
	if !ok {
		return nil, fmt.Errorf("no VM named %q", name)
	}
	var vm mo.VirtualMachine
	if err := property.DefaultCollector(s.Vim).RetrieveOne(ctx, ref, []string{"name", "runtime.powerState", "config.vAppConfig"}, &vm); err != nil {
		return nil, err
	}
	out := &SensorVM{Name: vm.Name, ID: ref.Value, Power: string(vm.Runtime.PowerState), Values: map[string]string{}, ref: ref}
	if vm.Config == nil || vm.Config.VAppConfig == nil {
		return nil, ErrNotSensorVM
	}
	info := vm.Config.VAppConfig.GetVmConfigInfo()
	if info == nil {
		return nil, ErrNotSensorVM
	}
	secret := secretKeys()
	sensor := false
	for _, p := range info.Property {
		switch {
		case p.Id == "Corelight_Fleet_Server":
			sensor = true
			out.Values[p.Id] = p.Value
		case secret[p.Id]:
			if p.Value != "" {
				out.SecretsSet = append(out.SecretsSet, p.Id)
				out.secrets = append(out.secrets, p)
			}
		default:
			out.Values[p.Id] = p.Value
		}
		for _, k := range roleKeys[RoleAddress] {
			if p.Id == k && p.Value != "" {
				out.Address = p.Value
			}
		}
	}
	if !sensor {
		return nil, ErrNotSensorVM
	}
	sort.Strings(out.SecretsSet)
	return out, nil
}

// ShutdownGuest asks the guest OS to shut down and waits for the VM to
// power off. It never forces a power-off.
func (s *Session) ShutdownGuest(ctx context.Context, v *SensorVM, limit time.Duration) error {
	vm := object.NewVirtualMachine(s.Vim, v.ref)
	if err := vm.ShutdownGuest(ctx); err != nil {
		return fmt.Errorf("guest shutdown of %s (needs VMware Tools running in the guest): %w", v.Name, err)
	}
	deadline := time.Now().Add(limit)
	for {
		st, err := vm.PowerState(ctx)
		if err != nil {
			return err
		}
		if st == types.VirtualMachinePowerStatePoweredOff {
			v.Power = string(st)
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not power off within %s after the guest shutdown; it was not forced off", v.Name, limit)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// ClearSecrets empties the secret vApp property values (community string,
// Customer ID, seedling key). The guest received them on its first boot;
// afterwards they are only readable by vCenter users who can see the VM's
// settings.
func (s *Session) ClearSecrets(ctx context.Context, v *SensorVM) error {
	if len(v.secrets) == 0 {
		return nil
	}
	// An edit cannot empty a value: the SOAP encoding omits an empty
	// value, so vCenter keeps the old one. Remove each property, then add
	// it back with the same definition and no value.
	remove, add := clearSpecs(v.secrets)
	vm := object.NewVirtualMachine(s.Vim, v.ref)
	reconfigure := func(specs []types.VAppPropertySpec) error {
		task, err := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{VAppConfig: &types.VmConfigSpec{Property: specs}})
		if err == nil {
			err = task.Wait(ctx)
		}
		return err
	}
	if err := reconfigure(remove); err != nil {
		return fmt.Errorf("removing the secret vApp properties of %s: %w", v.Name, err)
	}
	if err := reconfigure(add); err != nil {
		return fmt.Errorf("the secret vApp properties of %s were removed but adding them back empty failed (the sensor does not need them after its first boot): %w", v.Name, err)
	}
	return nil
}

// clearSpecs returns the specs that remove the properties and add them
// back with the same definition and no value.
func clearSpecs(props []types.VAppPropertyInfo) (remove, add []types.VAppPropertySpec) {
	for _, p := range props {
		remove = append(remove, types.VAppPropertySpec{ArrayUpdateSpec: types.ArrayUpdateSpec{Operation: types.ArrayUpdateOperationRemove, RemoveKey: p.Key}})
		empty := p
		empty.Value = ""
		add = append(add, types.VAppPropertySpec{ArrayUpdateSpec: types.ArrayUpdateSpec{Operation: types.ArrayUpdateOperationAdd}, Info: &empty})
	}
	return remove, add
}

// PowerOn powers the VM on through vCenter, which hands the guest its
// current vApp properties.
func (s *Session) PowerOn(ctx context.Context, v *SensorVM) error {
	vm := object.NewVirtualMachine(s.Vim, v.ref)
	task, err := vm.PowerOn(ctx)
	if err == nil {
		err = task.Wait(ctx)
	}
	if err != nil {
		return fmt.Errorf("powering on %s: %w", v.Name, err)
	}
	v.Power = string(types.VirtualMachinePowerStatePoweredOn)
	return nil
}
