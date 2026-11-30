package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

var (
	_ resource.ResourceWithConfigure   = &switchportResource{}
	_ resource.ResourceWithImportState = &switchportResource{}
	_ resource.ResourceWithModifyPlan  = &switchportResource{}
)

// newInterfaceSwitchportResource is resource "fsnetconf_interface_switchport":
// the bridge:swport settings of one port (mode, access VLAN, trunk allowed
// VLANs), any port that is not protected. A trunk may carry any VLAN, every
// VLAN included ("all", written as add-vlan 1-4094 alone).
//
// Trunks are written whole, in one edit and one confirmed commit: mode 2,
// the native VLAN (pvid) and the allowed list, as the pair the switch itself
// reports: add-vlan the set, rmv-vlan its complement in 1-4094. A trunk
// carries every VLAN by default on this switch, so a trunk is never written
// without its list, and the read-back must show exactly that pair, or the
// commit is undone.
//
// Any mode change also writes the port's VLAN (access_vlan), because the
// switch resets it to 1 when a port leaves trunk mode, which would put the
// port into VLAN 1 unasked.
//
// Destroy returns the port to the switch's defaults by default (on_destroy =
// "remove"): an empty <mode/pvid nc:operation="remove"/>, verified by
// reading back mode 1 and pvid 1. on_destroy = "fail" refuses the destroy
// and changes nothing.
//
// A setting that already has the wanted value is never written, so a port
// that is already a trunk with all VLANs can be managed with mode = "trunk"
// and trunk_allowed_vlans = "all" without any write.
func newInterfaceSwitchportResource() resource.Resource { return &switchportResource{} }

type switchportResource struct {
	pd *providerData
}

type switchportModel struct {
	Name              types.String    `tfsdk:"name"`
	Mode              types.String    `tfsdk:"mode"`
	AccessVLAN        types.Int64     `tfsdk:"access_vlan"`
	TrunkAllowedVLANs vlanRangesValue `tfsdk:"trunk_allowed_vlans"`
	OnDestroy         types.String    `tfsdk:"on_destroy"`
}

// on_destroy values.
const (
	onDestroyRemove = "remove" // default: back to the switch's defaults
	onDestroyFail   = "fail"   // refuse the destroy, change nothing
)

// onDestroy returns the policy in v, defaulting to "remove" (null after an
// import, or in a state that does not record it).
func onDestroy(v types.String) string {
	if v.IsNull() || v.IsUnknown() || v.ValueString() == "" {
		return onDestroyRemove
	}
	return v.ValueString()
}

const privateSwitchportOriginalsKey = "switchport_originals"

// switchportOriginals records the port's switchport settings before this
// resource first managed it. Neither on_destroy policy uses them; they are
// recorded so that the state holds what the port had before Terraform
// managed it, for a policy that would restore it.
type switchportOriginals struct {
	Mode     *uint32  `json:"mode"`
	PVID     *uint32  `json:"pvid"`
	AllowAdd []string `json:"allow_add"`
	AllowRmv []string `json:"allow_rmv"`
}

func (r *switchportResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_interface_switchport"
}

func (r *switchportResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: portDescription("Switchport settings of one") + " Settings you do not set are never written. " +
			"A trunk is written whole: `mode = \"trunk\"` needs `trunk_allowed_vlans` and `access_vlan` (its native VLAN), " +
			"written in one commit. Changing the mode needs `access_vlan`. " +
			"Destroy returns the port to the switch's defaults (see `on_destroy`).",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: portNameDescription(),
				Validators:          []validator.String{interfaceNameValidator(true)},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"mode": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "`access` (code 1) or `trunk` (code 2). Other codes read as `other(N)`. " +
					"`trunk` needs `trunk_allowed_vlans` and `access_vlan`; any change of mode needs `access_vlan`.",
				Validators:    []validator.String{stringOneOf("access", "trunk")},
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"access_vlan": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "The port's VLAN (`swport/pvid`: the access VLAN, or a trunk's native VLAN). " +
					"Any VLAN, 1-4094; a protected VLAN too (protection covers its entry, not its ports).",
				Validators:    []validator.Int64{vlanValidator()},
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"trunk_allowed_vlans": schema.StringAttribute{
				Optional:   true,
				Computed:   true,
				CustomType: vlanRangesType{},
				MarkdownDescription: "A trunk's allowed VLANs as a range, e.g. `100-105` (`all` ≡ `1-4094`; order and " +
					"spelling do not matter). `\"\"` when the port has none. Only with `mode = \"trunk\"`. " +
					"Any VLANs; `all` is written as `add-vlan 1-4094`.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"on_destroy": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(onDestroyRemove),
				MarkdownDescription: "What destroying this resource does to the port. `remove` (default): " +
					"removes the port's switchport mode and VLAN, so the switch shows its defaults again (access, VLAN 1); the " +
					"provider checks that it does, and undoes the change if not. `fail`: refuse the destroy and change nothing " +
					"(stop managing the port with a `removed` block instead). Changing this setting writes nothing.",
				Validators: []validator.String{stringOneOf(onDestroyRemove, onDestroyFail)},
			},
		},
	}
}

func (r *switchportResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan reports blocked changes at plan time when the prior state shows
// that a write would be needed, and repeats the policy checks with the
// provider block's protections.
func (r *switchportResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		var st switchportModel
		resp.Diagnostics.Append(req.State.Get(ctx, &st)...)
		if r.pd != nil && onDestroy(st.OnDestroy) != onDestroyFail {
			if err := r.pd.policy.CheckInterface(st.Name.ValueString()); err != nil {
				refuseDestroyIfNotAllowed(r.pd, err, "Port", &resp.Diagnostics)
				return
			}
		}
		if onDestroy(st.OnDestroy) == onDestroyFail {
			resp.Diagnostics.AddWarning("Destroying this switchport resource will fail (on_destroy = \"fail\")",
				"The apply will refuse to destroy it and change nothing. To stop managing the port without changing the switch, use "+
					"`terraform state rm` (a `removed` block with `lifecycle { destroy = false }` works only for a resource without "+
					"for_each or count); or set on_destroy = \"remove\".")
		} else {
			was := fmt.Sprintf("%s was in VLAN %s.", st.Name.ValueString(), int64String(st.AccessVLAN))
			if st.Mode.ValueString() == "trunk" {
				was = fmt.Sprintf("%s was a trunk for VLANs %s with native VLAN %s; leaving trunk mode removes its allowed list too.",
					st.Name.ValueString(), st.TrunkAllowedVLANs.ValueString(), int64String(st.AccessVLAN))
			}
			resp.Diagnostics.AddWarning(fmt.Sprintf("Destroying returns %s to the switch's default switchport settings", st.Name.ValueString()),
				"on_destroy = \"remove\": the port's switchport mode and VLAN are removed, so the switch shows its "+
					"defaults again, access mode in VLAN 1. The provider checks the read-back and undoes the change if the switch shows anything else. "+was)
		}
		return
	}
	// Check what the CONFIGURATION sets, not the plan: for a setting the
	// configuration leaves out, the plan carries the switch's current value
	// (UseStateForUnknown), e.g. pvid 1, which is not ours to check.
	cfg := switchportConfigured(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if !cfg.Name.IsNull() && !cfg.Name.IsUnknown() {
		checkPolicyInterface(r.pd, cfg.Name.ValueString(), &resp.Diagnostics, "name")
	}
	if !cfg.AccessVLAN.IsNull() && !cfg.AccessVLAN.IsUnknown() {
		checkPolicyVLANMember(r.pd, cfg.AccessVLAN.ValueInt64(), &resp.Diagnostics, "access_vlan")
	}
	checkListNeedsTrunk(cfg, &resp.Diagnostics)
	if req.State.Raw.IsNull() || resp.Diagnostics.HasError() {
		return // create: what to write depends on the switch, checked at apply time
	}
	var state switchportModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// A new name replaces the resource (RequiresReplace), and a replace
	// includes a destroy. With on_destroy = "fail" that destroy is refused:
	// say so now, otherwise the plan looks fine and the apply fails, and
	// with create_before_destroy it would first write the new port and then
	// leave the old object "deposed" in state, failing on every apply.
	if !cfg.Name.IsNull() && !cfg.Name.IsUnknown() && cfg.Name.ValueString() != state.Name.ValueString() &&
		onDestroy(state.OnDestroy) == onDestroyFail {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Changing the port of a switchport resource needs a destroy",
			fmt.Sprintf("Changing name from %q to %q replaces the resource, which destroys the one for %s, and this resource has on_destroy = \"fail\". "+
				"Nothing was changed.\n\nTo manage %s instead, stop managing %s without changing the switch "+
				"(terraform state rm; or a removed block with lifecycle { destroy = false }, for a resource without for_each or count), "+
				"and add a new resource for %s; "+
				"or set on_destroy = \"remove\" first, which returns %s to the switch's defaults.",
				state.Name.ValueString(), cfg.Name.ValueString(), state.Name.ValueString(), cfg.Name.ValueString(), state.Name.ValueString(),
				cfg.Name.ValueString(), state.Name.ValueString()))
		return
	}
	cur := stateCurrent(state)
	edit := switchportEdit(r.pd, state.Name.ValueString(), cfg, cur, &resp.Diagnostics)
	if resp.Diagnostics.HasError() || edit == nil {
		return
	}
	// Leaving trunk mode drops the allowed list; the read-back
	// checks it. Without this the plan would keep the old list (it is
	// Computed with UseStateForUnknown) and the apply would contradict it.
	if edit.Mode != nil && *edit.Mode != fsmodel.SwportModeTrunk && cur.mode == "trunk" {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("trunk_allowed_vlans"), newVLANRanges(""))...)
	}
}

// switchportCurrent is what the switch (or state) has now.
type switchportCurrent struct {
	mode    string // "access", "trunk", "other(N)", or ""
	pvid    *uint32
	allowed string // the effective allowed VLANs, any spelling; "" for none
}

// stateCurrent is the port as the (refreshed) state records it.
func stateCurrent(st switchportModel) switchportCurrent {
	cur := switchportCurrent{mode: st.Mode.ValueString(), allowed: st.TrunkAllowedVLANs.ValueString()}
	if !st.AccessVLAN.IsNull() && !st.AccessVLAN.IsUnknown() {
		p := uint32(st.AccessVLAN.ValueInt64())
		cur.pvid = &p
	}
	return cur
}

// checkListNeedsTrunk refuses trunk_allowed_vlans without mode = "trunk":
// the provider writes an allowed list only as part of a whole trunk, and the
// switch takes a list only on a trunk.
func checkListNeedsTrunk(cfg switchportModel, diags *diag.Diagnostics) {
	if cfg.TrunkAllowedVLANs.IsNull() || cfg.Mode.IsUnknown() {
		return
	}
	if cfg.Mode.IsNull() || cfg.Mode.ValueString() != "trunk" {
		diags.AddAttributeError(path.Root("trunk_allowed_vlans"), "trunk_allowed_vlans needs mode = \"trunk\"",
			"An allowed-VLAN list belongs to a trunk: set mode = \"trunk\" (with access_vlan, the trunk's native VLAN), or remove trunk_allowed_vlans.")
	}
}

// switchportEdit returns the edit for the configured settings that differ
// from cur, or nil if nothing needs writing. It adds an error, and returns
// nil, when the change needs a setting the configuration leaves out, or a
// list the policy refuses. Unknown values (known only at apply)
// give nil without an error; the apply decides again with them known.
//
//   - A trunk (mode = "trunk") is written whole when it is new or its list
//     differs: mode 2, access_vlan and trunk_allowed_vlans, all required.
//     A different access_vlan alone is written alone.
//   - Any other change of mode needs access_vlan, and writes it with the
//     mode: the switch resets the VLAN to 1 when a port leaves trunk mode.
func switchportEdit(pd *providerData, name string, cfg switchportModel, cur switchportCurrent, diags *diag.Diagnostics) *fsmodel.SwportEdit {
	if cfg.Mode.IsUnknown() || cfg.AccessVLAN.IsUnknown() || cfg.TrunkAllowedVLANs.IsUnknown() {
		return nil
	}
	e := fsmodel.SwportEdit{Name: name}
	var wantMode string
	if !cfg.Mode.IsNull() {
		wantMode = cfg.Mode.ValueString()
	}
	if !cfg.AccessVLAN.IsNull() {
		p := uint32(cfg.AccessVLAN.ValueInt64())
		if cur.pvid == nil || *cur.pvid != p {
			e.PVID = &p
		}
	}
	modeChange := wantMode != "" && wantMode != cur.mode
	needVLAN := func(why string) bool {
		if cfg.AccessVLAN.IsNull() {
			diags.AddAttributeError(path.Root("access_vlan"), "access_vlan is needed", fmt.Sprintf("%s %s", name, why))
			return false
		}
		p := uint32(cfg.AccessVLAN.ValueInt64())
		e.PVID = &p // written with the mode even if unchanged
		return true
	}

	switch {
	case wantMode == "trunk":
		listDiffers := false
		if !cfg.TrunkAllowedVLANs.IsNull() {
			want, err := parseVLANRangesAttr(cfg.TrunkAllowedVLANs.ValueString())
			if err != nil {
				return nil // the attribute's validation reports it
			}
			have, herr := parseVLANRangesAttr(cur.allowed)
			listDiffers = herr != nil || !want.Equal(have)
			e.TrunkAllowed = &want
		}
		if !modeChange && !listDiffers {
			e.TrunkAllowed = nil
			break // at most the native VLAN changes
		}
		if cfg.TrunkAllowedVLANs.IsNull() {
			diags.AddAttributeError(path.Root("trunk_allowed_vlans"), "trunk_allowed_vlans is needed",
				fmt.Sprintf("%s becomes a trunk (it is %q now). A trunk carries every VLAN by default on this switch, VLAN 1 included, "+
					"so the provider writes a trunk only together with its allowed list, in one commit. Set trunk_allowed_vlans "+
					"(\"all\" for every VLAN).",
					name, cur.mode))
			return nil
		}
		if !needVLAN("becomes a trunk, or its allowed list changes: the provider writes a trunk whole, with its native VLAN (access_vlan).") {
			return nil
		}
		if e.TrunkAllowed.IsEmpty() {
			diags.AddAttributeError(path.Root("trunk_allowed_vlans"), "Empty allowed-VLAN list",
				"A trunk needs at least one allowed VLAN.")
			return nil
		}
		if pd != nil {
			if err := pd.policy.CheckVLANRanges("trunk_allowed_vlans", e.TrunkAllowed.String()); err != nil {
				diags.AddAttributeError(path.Root("trunk_allowed_vlans"), refusalTitle(err, "VLAN"), err.Error())
				return nil
			}
			if s := e.TrunkAllowed.String(); len(s) > normalize.MaxLeafListEntryLength || len(allVLANs.Subtract(*e.TrunkAllowed).String()) > normalize.MaxLeafListEntryLength {
				diags.AddAttributeError(path.Root("trunk_allowed_vlans"), "Allowed-VLAN list too long",
					fmt.Sprintf("Written as ranges, the list %q or its complement is longer than %d characters, the most one leaf-list entry takes. "+
						"Use fewer, longer ranges.", s, normalize.MaxLeafListEntryLength))
				return nil
			}
		}
		code := fsmodel.SwportModeTrunk
		e.Mode = &code
	case modeChange:
		code, err := fsmodel.SwportModeCode(wantMode)
		if err != nil {
			diags.AddAttributeError(path.Root("mode"), "Invalid mode", err.Error())
			return nil
		}
		if !needVLAN(fmt.Sprintf("changes mode from %q to %q, and the switch resets a port's VLAN to 1 when it leaves trunk mode, "+
			"which would put %s into VLAN 1 unasked. Set access_vlan, and it is written with the mode, in the same commit.", cur.mode, wantMode, name)) {
			return nil
		}
		e.Mode = &code
	}
	if e.Mode == nil && e.PVID == nil {
		return nil
	}
	return &e
}

func (r *switchportResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan switchportModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	cfg := switchportConfigured(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.Name.ValueString()

	cur, sp, gone, ok := r.read(ctx, name, false, &resp.Diagnostics)
	if gone {
		resp.Diagnostics.AddError("No switchport settings", fmt.Sprintf("The switch has no interface named %q: its aggregate port does not exist. "+
			"Create it first (fsnetconf_aggregate_port; depends_on, so that it comes first in the same apply).", name))
	}
	if !ok {
		return
	}
	edit := switchportEdit(r.pd, name, cfg, cur, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	setSwitchportOriginals(ctx, resp.Private, switchportOriginals{Mode: sp.Mode, PVID: sp.PVID, AllowAdd: sp.AllowAddVLAN, AllowRmv: sp.AllowRmvVLAN}, &resp.Diagnostics)

	after := sp
	if edit != nil {
		if after, ok = r.write(ctx, name, "manage", *edit, &resp.Diagnostics); !ok {
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, switchportState(name, after, plan.OnDestroy, &resp.Diagnostics))...)
}

func (r *switchportResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state switchportModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	_, sp, gone, ok := r.read(ctx, name, true, &resp.Diagnostics)
	if gone {
		dropGoneAggregateInterface(ctx, name, "its switchport settings", resp)
		return
	}
	if !ok {
		return
	}
	if b, d := req.Private.GetKey(ctx, privateSwitchportOriginalsKey); len(b) == 0 && !d.HasError() {
		// After an import: record what is there now.
		setSwitchportOriginals(ctx, resp.Private, switchportOriginals{Mode: sp.Mode, PVID: sp.PVID, AllowAdd: sp.AllowAddVLAN, AllowRmv: sp.AllowRmvVLAN}, &resp.Diagnostics)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, switchportState(name, sp, types.StringValue(onDestroy(state.OnDestroy)), &resp.Diagnostics))...)
}

func (r *switchportResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan, state switchportModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	cfg := switchportConfigured(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.Name.ValueString()
	edit := switchportEdit(r.pd, name, cfg, stateCurrent(state), &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if edit == nil {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}
	after, ok := r.write(ctx, name, "update", *edit, &resp.Diagnostics)
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, switchportState(name, after, plan.OnDestroy, &resp.Diagnostics))...)
}

// Delete applies on_destroy. "remove" (the default) removes the port's swport
// mode and pvid, so the switch shows its defaults again (mode 1, access;
// pvid 1). The read-back must show exactly those defaults, or the confirmed
// commit is undone. "fail" refuses and changes nothing.
func (r *switchportResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state switchportModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	if onDestroy(state.OnDestroy) == onDestroyFail {
		resp.Diagnostics.AddError("Destroy refused (on_destroy = \"fail\")",
			fmt.Sprintf("Nothing was changed on %s. This switchport resource has on_destroy = \"fail\".\n\n"+
				"To stop managing the port without changing the switch, either run\n  terraform state rm <resource address>\n"+
				"or replace the resource block with\n  removed {\n    from = <resource address>\n    lifecycle {\n      destroy = false\n    }\n  }\n"+
				"To return the port to the switch's defaults instead, set on_destroy = \"remove\" and apply, then destroy.", name))
		return
	}
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	edit, err := fsmodel.EditSwportRemove(name)
	if err != nil {
		resp.Diagnostics.AddError("Invalid change", err.Error())
		return
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_interface_switchport %s: back to the switch defaults (on_destroy = remove)", name),
		Filter:  fsmodel.FilterInterfaceSwport(name),
		Precondition: func(before *fsmodel.Data) error {
			i, ok := before.Interface(name)
			if !ok {
				return interfaceMissing(name, fmt.Errorf("%s has no switchport settings", name))
			}
			if i.Swport == nil {
				return fmt.Errorf("%s has no switchport settings", name)
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			i, ok := after.Interface(name)
			if !ok || i.Swport == nil {
				return fmt.Errorf("%s has no switchport settings after the change", name)
			}
			if i.Swport.Mode == nil || *i.Swport.Mode != fsmodel.SwportDefaultMode || i.Swport.PVID == nil || *i.Swport.PVID != fsmodel.SwportDefaultPVID {
				return fmt.Errorf("after removing mode and pvid, %s reads back mode %s and pvid %s, not the defaults %d and %d",
					name, uint32String(i.Swport.Mode), uint32String(i.Swport.PVID), fsmodel.SwportDefaultMode, fsmodel.SwportDefaultPVID)
			}
			if i.Swport.HasAllowVLAN {
				return fmt.Errorf("after removing mode and pvid, %s still has an allowed-VLAN list (add-vlan %q, rmv-vlan %q); "+
					"leaving trunk mode on the CLI drops it", name, i.Swport.AllowAddVLAN, i.Swport.AllowRmvVLAN)
			}
			return nil
		},
	})
	if errors.Is(err, errAggregateInterfaceGone) {
		warnAggregateInterfaceGone(name, &resp.Diagnostics)
		return
	}
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not return "+name+" to the switch's default switchport settings", err)
		return
	}
	addWarnings(&resp.Diagnostics, "fsnetconf_interface_switchport", res.Warnings)
}

// ImportState takes the port name: terraform import fsnetconf_interface_switchport.x TF0/5.
func (r *switchportResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if r.pd != nil {
		if err := r.pd.policy.CheckInterface(req.ID); err != nil {
			resp.Diagnostics.AddError(refusalTitle(err, "Port"), err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

// switchportConfigured returns the configuration (not the plan): unset
// attributes are null.
func switchportConfigured(ctx context.Context, cfg tfsdk.Config, diags *diag.Diagnostics) switchportModel {
	var m switchportModel
	diags.Append(cfg.Get(ctx, &m)...)
	return m
}

// read reads one port's switchport settings. A refresh may be served from
// the batched snapshot (batch_reads); Create reads afresh before it writes.
// read returns name's switchport settings. gone: name is an aggregate
// port's interface (Ag<N>) and the switch has none, because its group was
// deleted; nothing is added to diags then, the caller decides. A physical
// port without them is an error.
func (r *switchportResource) read(ctx context.Context, name string, refresh bool, diags *diag.Diagnostics) (cur switchportCurrent, sp *fsmodel.Swport, gone, ok bool) {
	data, err := r.pd.read(ctx, "fsnetconf_interface_switchport", refresh && r.pd.inSnapshotPort(name), fsmodel.FilterInterfaceSwport(name), diags)
	if err != nil {
		addNetconfError(diags, "Could not read the switchport settings of "+name, err)
		return switchportCurrent{}, nil, false, false
	}
	i, found := data.Interface(name)
	if !found && normalize.IsAggregatePortName(name) {
		return switchportCurrent{}, nil, true, false
	}
	if !found || i.Swport == nil {
		diags.AddError("No switchport settings", fmt.Sprintf("The switch returned no bridge:swport settings for %q.", name))
		return switchportCurrent{}, nil, false, false
	}
	if i.Swport.HasHybridVLAN {
		diags.AddWarning("Hybrid VLAN settings present", name+" has hybrid-vlan settings, which this provider does not model.")
	}
	cur = switchportCurrent{pvid: i.Swport.PVID, allowed: allowedString(name, i.Swport, diags)}
	if i.Swport.Mode != nil {
		cur.mode = fsmodel.SwportModeName(*i.Swport.Mode)
	}
	return cur, i.Swport, false, true
}

// write runs one transaction for e and returns the read-back swport.
func (r *switchportResource) write(ctx context.Context, name, what string, e fsmodel.SwportEdit, diags *diag.Diagnostics) (*fsmodel.Swport, bool) {
	edit, err := fsmodel.EditSwport(e)
	if err != nil {
		diags.AddError("Invalid change", err.Error())
		return nil, false
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_interface_switchport %s: %s", name, what),
		Filter:  fsmodel.FilterInterfaceSwport(name),
		Precondition: func(before *fsmodel.Data) error {
			i, ok := before.Interface(name)
			if !ok {
				return interfaceMissing(name, fmt.Errorf("%s has no switchport settings", name))
			}
			if i.Swport == nil {
				return fmt.Errorf("%s has no switchport settings", name)
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			i, ok := after.Interface(name)
			if !ok || i.Swport == nil {
				return fmt.Errorf("%s has no switchport settings after the change", name)
			}
			sp := i.Swport
			if e.Mode != nil && (sp.Mode == nil || *sp.Mode != *e.Mode) {
				return fmt.Errorf("%s mode reads back as %v, want %d", name, uint32String(sp.Mode), *e.Mode)
			}
			if e.PVID != nil && (sp.PVID == nil || *sp.PVID != *e.PVID) {
				return fmt.Errorf("%s pvid reads back as %v, want %d", name, uint32String(sp.PVID), *e.PVID)
			}
			if e.TrunkAllowed != nil {
				return verifyTrunkPair(name, sp, *e.TrunkAllowed)
			}
			if e.Mode != nil && *e.Mode != fsmodel.SwportModeTrunk && sp.HasAllowVLAN {
				return fmt.Errorf("%s is no longer a trunk but still has an allowed-VLAN list (add-vlan %q, rmv-vlan %q); "+
					"leaving trunk mode on the CLI drops it", name, sp.AllowAddVLAN, sp.AllowRmvVLAN)
			}
			return nil
		},
	})
	if err != nil {
		addNetconfError(diags, fmt.Sprintf("Could not %s the switchport settings of %s", what, name), err)
		return nil, false
	}
	addWarnings(diags, "fsnetconf_interface_switchport", res.Warnings)
	i, _ := res.After.Interface(name)
	return i.Swport, true
}

func switchportState(name string, sp *fsmodel.Swport, policy types.String, diags *diag.Diagnostics) *switchportModel {
	m := &switchportModel{
		Name:              types.StringValue(name),
		Mode:              types.StringNull(),
		AccessVLAN:        uint32PtrValue(sp.PVID),
		TrunkAllowedVLANs: newVLANRanges(allowedString(name, sp, diags)),
		OnDestroy:         types.StringValue(onDestroy(policy)),
	}
	if sp.Mode != nil {
		m.Mode = types.StringValue(fsmodel.SwportModeName(*sp.Mode))
	}
	return m
}

// allVLANs is 1-4094, in which a trunk's rmv-vlan is the complement of its
// add-vlan.
var allVLANs = func() normalize.VLANSet {
	s, err := normalize.VLANRange(normalize.MinVLAN, normalize.MaxVLAN)
	if err != nil {
		panic(err)
	}
	return s
}()

// allowedSets parses a port's allow-vlan leaf-lists.
func allowedSets(sp *fsmodel.Swport) (add, rmv normalize.VLANSet, err error) {
	if add, err = normalize.ParseVLANLeafList(sp.AllowAddVLAN); err != nil {
		return add, rmv, fmt.Errorf("add-vlan %q: %w", sp.AllowAddVLAN, err)
	}
	if rmv, err = normalize.ParseVLANLeafList(sp.AllowRmvVLAN); err != nil {
		return add, rmv, fmt.Errorf("rmv-vlan %q: %w", sp.AllowRmvVLAN, err)
	}
	return add, rmv, nil
}

// allowedString renders a port's effective allowed VLANs canonically:
// add-vlan minus rmv-vlan. On this switch add-vlan is the effective set and
// rmv-vlan its exact complement in 1-4094, so this is
// add-vlan; anything else is reported in a warning. "" when there is no list.
func allowedString(name string, sp *fsmodel.Swport, diags *diag.Diagnostics) string {
	if len(sp.AllowAddVLAN) == 0 && len(sp.AllowRmvVLAN) == 0 {
		return ""
	}
	add, rmv, err := allowedSets(sp)
	if err != nil {
		diags.AddWarning("Unparsable allowed-VLAN list", fmt.Sprintf("%s %v", name, err))
		return fmt.Sprint(sp.AllowAddVLAN)
	}
	eff := add.Subtract(rmv)
	if !rmv.IsEmpty() && !rmv.Equal(allVLANs.Subtract(add)) {
		diags.AddWarning("Unexpected allowed-VLAN list",
			fmt.Sprintf("%s has add-vlan %q and rmv-vlan %q. On this switch rmv-vlan has always been the exact complement of add-vlan; "+
				"trunk_allowed_vlans shows add-vlan minus rmv-vlan, %q.", name, sp.AllowAddVLAN, sp.AllowRmvVLAN, eff.String()))
	}
	return eff.String()
}

// verifyTrunkPair checks the read-back of a trunk write: exactly
// the pair written, add-vlan the set and rmv-vlan its complement.
func verifyTrunkPair(name string, sp *fsmodel.Swport, want normalize.VLANSet) error {
	add, rmv, err := allowedSets(sp)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if !add.Equal(want) || !rmv.Equal(allVLANs.Subtract(want)) {
		return fmt.Errorf("%s reads back add-vlan %q and rmv-vlan %q, want exactly %q and %q",
			name, sp.AllowAddVLAN, sp.AllowRmvVLAN, want.String(), allVLANs.Subtract(want).String())
	}
	return nil
}

func uint32String(p *uint32) string {
	if p == nil {
		return "absent"
	}
	return fmt.Sprint(*p)
}

func setSwitchportOriginals(ctx context.Context, p privateState, o switchportOriginals, diags *diag.Diagnostics) {
	b, err := json.Marshal(o)
	if err != nil {
		diags.AddError("Internal error", err.Error())
		return
	}
	diags.Append(p.SetKey(ctx, privateSwitchportOriginalsKey, b)...)
}

func int64String(v types.Int64) string {
	if v.IsNull() || v.IsUnknown() {
		return "(unknown)"
	}
	return fmt.Sprint(v.ValueInt64())
}
