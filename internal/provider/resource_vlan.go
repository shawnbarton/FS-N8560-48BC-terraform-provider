package provider

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

var (
	_ resource.ResourceWithConfigure   = &vlanResource{}
	_ resource.ResourceWithImportState = &vlanResource{}
	_ resource.ResourceWithModifyPlan  = &vlanResource{}
)

// newVLANResource is resource "fsnetconf_vlan": one VLAN,
// /bridge/vlan/entry[id] in the FS bridge model. Any VLAN that is not
// protected, and never the deletion of VLAN 1.
func newVLANResource() resource.Resource { return &vlanResource{} }

type vlanResource struct {
	pd *providerData
}

type vlanModel struct {
	ID   types.Int64  `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
}

// errVLANGone marks a Delete whose VLAN is already gone.
var errVLANGone = errors.New("the VLAN does not exist on the switch")

func (r *vlanResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vlan"
}

func (r *vlanResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "One VLAN. Every create, update and delete is its own confirmed-commit transaction.",
		Attributes: map[string]schema.Attribute{
			"id": schema.Int64Attribute{
				Required: true,
				MarkdownDescription: "VLAN ID, 1-4094, not in `protected_vlans`. VLAN 1 can be managed but never deleted. " +
					"Changing it replaces the resource.",
				Validators: []validator.Int64{vlanValidator()},
				// RequiresReplace: a different ID is a different VLAN, so
				// Terraform deletes the old one and creates the new one.
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "VLAN name, 1-64 characters. If not set, the switch picks one " +
					"(VLAN 1 reads `VLAN0001`, so presumably `VLAN0100` for VLAN 100) and it is recorded without a diff.",
				Validators: []validator.String{vlanNameValidator(), printableValidator()},
				// UseStateForUnknown: when the configuration does not set the
				// name, plan the value already in state instead of "(known
				// after apply)".
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *vlanResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan repeats the policy check with the provider block's protections,
// so the error shows in `terraform plan`. A destroy is checked too: VLAN 1 is
// never deleted, nor a protected VLAN.
func (r *vlanResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() { // destroy
		if r.pd != nil && !req.State.Raw.IsNull() {
			var state vlanModel
			resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
			if !resp.Diagnostics.HasError() {
				r.checkDelete(state.ID.ValueInt64(), &resp.Diagnostics)
			}
		}
		return
	}
	var plan vlanModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.ID.IsUnknown() {
		return
	}
	checkPolicyVLAN(r.pd, plan.ID.ValueInt64(), &resp.Diagnostics, "id")
	// A new id replaces the resource, and the replace deletes the old VLAN.
	if r.pd != nil && !req.State.Raw.IsNull() {
		var state vlanModel
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
		if !resp.Diagnostics.HasError() && state.ID.ValueInt64() != plan.ID.ValueInt64() {
			r.checkDelete(state.ID.ValueInt64(), &resp.Diagnostics)
		}
	}
}

func (r *vlanResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan vlanModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := int(plan.ID.ValueInt64())
	var name *string
	if !plan.Name.IsNull() && !plan.Name.IsUnknown() {
		n := plan.Name.ValueString()
		name = &n
	}

	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_vlan %d: create", id),
		Filter:  fsmodel.FilterVLANs(id),
		Precondition: func(before *fsmodel.Data) error {
			if _, ok := before.VLAN(uint32(id)); ok {
				return fmt.Errorf("VLAN %d already exists on the switch, so it is not created again. "+
					"To manage it, import it: an import block with id = \"%d\" (in the example configuration, adopt = true), "+
					"or terraform import <resource address> %d", id, id, id)
			}
			return nil
		},
		Edit:   fsmodel.EditVLANMerge(id, name),
		Verify: verifyVLAN(id, name),
	})
	if err != nil {
		addNetconfError(&resp.Diagnostics, fmt.Sprintf("Could not create VLAN %d", id), explainVLANNameTaken(err, name))
		return
	}
	addWarnings(&resp.Diagnostics, "fsnetconf_vlan", res.Warnings)
	v, _ := res.After.VLAN(uint32(id))
	plan.Name = optionalString(v.Name)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read refreshes the state from the switch. A VLAN that is gone is removed
// from state, so the next plan proposes to create it again (drift).
func (r *vlanResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state vlanModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := int(state.ID.ValueInt64())

	data, err := r.pd.read(ctx, "fsnetconf_vlan", r.pd.inSnapshotVLAN(id), fsmodel.FilterVLANs(id), &resp.Diagnostics)
	if err != nil {
		addNetconfError(&resp.Diagnostics, fmt.Sprintf("Could not read VLAN %d", id), err)
		return
	}
	v, ok := data.VLAN(uint32(id))
	if !ok {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Name = optionalString(v.Name)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update can only change the name (a new id replaces the resource).
func (r *vlanResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan vlanModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := int(plan.ID.ValueInt64())
	if plan.Name.IsNull() || plan.Name.IsUnknown() {
		// Nothing the provider manages has changed.
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}
	name := plan.Name.ValueString()
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_vlan %d: rename", id),
		Filter:  fsmodel.FilterVLANs(id),
		Precondition: func(before *fsmodel.Data) error {
			if _, ok := before.VLAN(uint32(id)); !ok {
				return fmt.Errorf("VLAN %d no longer exists on the switch; run terraform plan again to recreate it", id)
			}
			return nil
		},
		Edit:   fsmodel.EditVLANMerge(id, &name),
		Verify: verifyVLAN(id, &name),
	})
	if err != nil {
		addNetconfError(&resp.Diagnostics, fmt.Sprintf("Could not update VLAN %d", id), explainVLANNameTaken(err, &name))
		return
	}
	addWarnings(&resp.Diagnostics, "fsnetconf_vlan", res.Warnings)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *vlanResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state vlanModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := int(state.ID.ValueInt64())
	if r.checkDelete(int64(id), &resp.Diagnostics); resp.Diagnostics.HasError() {
		return
	}
	var before *fsmodel.Data
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_vlan %d: delete", id),
		// The VLAN and the switchport settings of every interface (no names:
		// the filter selects them all): a VLAN still used by a port is not
		// deleted (see vlanInUse).
		Filter: fsmodel.FilterVLANs(id) + fsmodel.FilterInterfaceSwport(),
		Precondition: func(b *fsmodel.Data) error {
			before = b
			if _, ok := b.VLAN(uint32(id)); !ok {
				return errVLANGone
			}
			return vlanInUse(b, id)
		},
		Edit: fsmodel.EditVLANDelete(id),
		Verify: func(after *fsmodel.Data) error {
			if _, ok := after.VLAN(uint32(id)); ok {
				return fmt.Errorf("VLAN %d is still there after the delete", id)
			}
			return portsUnchanged(before, after, interfaceNames(before))
		},
	})
	if errors.Is(err, errVLANGone) {
		resp.Diagnostics.AddWarning("VLAN already gone", fmt.Sprintf("VLAN %d was not on the switch; nothing was changed.", id))
		return
	}
	if err != nil {
		addNetconfError(&resp.Diagnostics, fmt.Sprintf("Could not delete VLAN %d", id), err)
		return
	}
	addWarnings(&resp.Diagnostics, "fsnetconf_vlan", res.Warnings)
}

// ImportState takes the VLAN ID: terraform import fsnetconf_vlan.x 100.
// Read then fills in the name.
func (r *vlanResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id, err := strconv.Atoi(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("Expected a VLAN ID such as 100, got %q.", req.ID))
		return
	}
	if r.pd != nil {
		if err := r.pd.policy.CheckVLAN(id); err != nil {
			resp.Diagnostics.AddError(refusalTitle(err, "VLAN"), err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), int64(id))...)
}

// checkDelete refuses to delete VLAN 1 or a protected VLAN.
func (r *vlanResource) checkDelete(id int64, diags *diag.Diagnostics) {
	if err := r.pd.policy.CheckVLANDelete(int(id)); err != nil {
		diags.AddError(fmt.Sprintf("VLAN %d cannot be deleted", id), err.Error()+
			". To stop managing it without deleting it, run terraform state rm with its resource address. A removed block "+
			"with lifecycle { destroy = false } works only for a resource without for_each or count: it cannot name one "+
			"instance, such as fsnetconf_vlan.this[\"100\"] in the example configuration.")
	}
}

// interfaceNames lists the interfaces in data, sorted.
func interfaceNames(data *fsmodel.Data) []string {
	if data == nil {
		return nil
	}
	var names []string
	for _, i := range data.SortedInterfaces() {
		names = append(names, i.Name)
	}
	return names
}

// verifyVLAN checks the read-back after the confirmed commit.
func verifyVLAN(id int, name *string) func(*fsmodel.Data) error {
	return func(after *fsmodel.Data) error {
		v, ok := after.VLAN(uint32(id))
		if !ok {
			return fmt.Errorf("VLAN %d is not in running", id)
		}
		if name != nil && (v.Name == nil || *v.Name != *name) {
			return fmt.Errorf("VLAN %d name reads back as %q, want %q", id, derefString(v.Name), *name)
		}
		return nil
	}
}

func optionalString(p *string) types.String {
	if p == nil {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

// vlanInUse refuses to delete a VLAN that a port still uses as its
// access/native VLAN (pvid) or lists in its allowed VLANs. What FSOS does to
// such a port when its VLAN disappears is unknown: if it fell back to VLAN 1,
// the port would end up in VLAN 1 without VLAN 1 ever appearing in an edit,
// invisible to every guard.
//
// Every port is read, and a trunk for every VLAN (add-vlan 1-4094, a trunk's
// default) does not count as using the VLAN: otherwise one such trunk would
// stop every VLAN from ever being deleted.
func vlanInUse(before *fsmodel.Data, id int) error {
	for _, i := range before.SortedInterfaces() {
		sp := i.Swport
		if sp == nil {
			continue
		}
		if sp.PVID != nil && int(*sp.PVID) == id {
			return fmt.Errorf("VLAN %d is still the VLAN (pvid) of %s, so it is not deleted: deleting it could send the port back to VLAN 1. "+
				"Move the port to another VLAN first (fsnetconf_interface_switchport.access_vlan), or reference the VLAN from the "+
				"switchport resource so Terraform orders the changes", id, i.Name)
		}
		if len(sp.AllowAddVLAN) > 0 {
			set, err := normalize.ParseVLANLeafList(sp.AllowAddVLAN)
			if err == nil && set.Equal(allVLANs) {
				continue
			}
			if err != nil || set.Contains(id) {
				return fmt.Errorf("VLAN %d may be in the allowed list of %s (%q), so it is not deleted", id, i.Name, sp.AllowAddVLAN)
			}
		}
	}
	return nil
}

// portsUnchanged checks that deleting a VLAN changed none of ports'
// switchport settings; otherwise the delete is reverted.
func portsUnchanged(before, after *fsmodel.Data, ports []string) error {
	if before == nil {
		return nil
	}
	for _, name := range ports {
		b, okB := before.Interface(name)
		a, okA := after.Interface(name)
		if okB != okA {
			return fmt.Errorf("%s appeared or disappeared after the VLAN delete", name)
		}
		if !okB || b.Swport == nil || a.Swport == nil {
			continue
		}
		if uint32String(b.Swport.Mode) != uint32String(a.Swport.Mode) || uint32String(b.Swport.PVID) != uint32String(a.Swport.PVID) {
			return fmt.Errorf("deleting the VLAN changed %s: mode %s -> %s, pvid %s -> %s",
				name, uint32String(b.Swport.Mode), uint32String(a.Swport.Mode), uint32String(b.Swport.PVID), uint32String(a.Swport.PVID))
		}
	}
	return nil
}

// vlanNameTaken is FSOS's refusal, at <commit>, of a VLAN name another VLAN
// already has.
const vlanNameTaken = "Failed to rename the vlan"

// explainVLANNameTaken adds what that refusal means to err.
func explainVLANNameTaken(err error, name *string) error {
	var e *netconf.Error
	if name == nil || !errors.As(err, &e) || e.Kind != netconf.KindRPC || !strings.Contains(e.Msg, vlanNameTaken) {
		return err
	}
	c := *e
	c.Msg += fmt.Sprintf("\n\nFSOS refuses a VLAN name that another VLAN already has. Is %q already the name of another VLAN? "+
		"Give each VLAN its own name (on the switch CLI, `show vlan` lists them).", *name)
	return &c
}
