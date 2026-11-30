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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/sandbox"
)

var (
	_ resource.ResourceWithConfigure   = &interfaceResource{}
	_ resource.ResourceWithImportState = &interfaceResource{}
	_ resource.ResourceWithModifyPlan  = &interfaceResource{}
)

// newInterfaceResource is resource "fsnetconf_interface": the description,
// admin state and MTU of one port, any port that is not protected.
//
// A port cannot be created or deleted. "Create" starts managing it and
// records what was there; "Delete" puts back the recorded values of the
// settings this resource managed.
func newInterfaceResource() resource.Resource { return &interfaceResource{} }

type interfaceResource struct {
	pd *providerData
}

type interfaceModel struct {
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Enable      types.Bool   `tfsdk:"enable"`
	MTU         types.Int64  `tfsdk:"mtu"`
}

// privateOriginalsKey is the private-state key holding interfaceOriginals.
// PRIVATE STATE is provider-only data stored with the resource in the state
// file; Terraform never shows it in plans and passes it back on every call.
const privateOriginalsKey = "originals"

// interfaceOriginals is what the port looked like before this resource
// first managed it, and which settings it has managed since.
type interfaceOriginals struct {
	// Description is nil if the leaf was absent (no description).
	Description *string `json:"description"`
	Enable      *bool   `json:"enable"`
	// MTU is nil when no original MTU was recorded.
	MTU *uint32 `json:"mtu,omitempty"`
	// Managed lists the settings ever set in configuration; Delete restores
	// exactly these.
	ManagedDescription bool `json:"managed_description"`
	ManagedEnable      bool `json:"managed_enable"`
	ManagedMTU         bool `json:"managed_mtu,omitempty"`
}

// originalsOf records what i has now, managing nothing yet.
func originalsOf(i *fsmodel.Interface) interfaceOriginals {
	return interfaceOriginals{Description: i.Description, Enable: i.Enable, MTU: i.MTU}
}

// interfaceSettings are the settings one write changes. A nil field is
// left alone.
type interfaceSettings struct {
	Description *string
	Enable      *bool
	MTU         *uint32
}

func (s interfaceSettings) empty() bool {
	return s.Description == nil && s.Enable == nil && s.MTU == nil
}

func (r *interfaceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_interface"
}

func (r *interfaceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: portDescription("Description, admin state and MTU of one") + " Settings you do not set are never written. " +
			"Destroying the resource restores the values found when it was created (or imported).",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: portNameDescription(),
				Validators:          []validator.String{interfaceNameValidator(true)},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"description": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "Port description. `\"\"` means none (the switch then omits the leaf). " +
					"If not set, the switch's value is recorded but never changed.",
				Validators:    []validator.String{printableValidator(), descriptionLengthValidator()},
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"enable": schema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Administrative state; `false` shuts the port down. If not set, never changed.",
				PlanModifiers:       []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"mtu": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: fmt.Sprintf("MTU in bytes, %d-%d (the range in FS's N8560 CLI reference). "+
					"If not set, the switch's value is recorded but never changed. It is never removed, only set.", sandbox.MTUMin, sandbox.MTUMax),
				Validators:    []validator.Int64{int64Between(sandbox.MTUMin, sandbox.MTUMax)},
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *interfaceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (r *interfaceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() { // destroy: puts back the port's earlier settings
		var st interfaceModel
		if resp.Diagnostics.Append(req.State.Get(ctx, &st)...); !resp.Diagnostics.HasError() && r.pd != nil {
			refuseDestroyIfNotAllowed(r.pd, r.pd.policy.CheckInterface(st.Name.ValueString()), "Port", &resp.Diagnostics)
		}
		return
	}
	var plan interfaceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Name.IsUnknown() {
		return
	}
	checkPolicyInterface(r.pd, plan.Name.ValueString(), &resp.Diagnostics, "name")
}

// configuredSettings reports which settings the configuration sets (not
// the plan: the plan also carries computed values).
func configuredSettings(ctx context.Context, cfg tfsdk.Config, diags *diag.Diagnostics) interfaceSettings {
	var m interfaceModel
	var s interfaceSettings
	diags.Append(cfg.Get(ctx, &m)...)
	if !m.Description.IsNull() && !m.Description.IsUnknown() {
		d := m.Description.ValueString()
		s.Description = &d
	}
	if !m.Enable.IsNull() && !m.Enable.IsUnknown() {
		e := m.Enable.ValueBool()
		s.Enable = &e
	}
	if !m.MTU.IsNull() && !m.MTU.IsUnknown() {
		// The validator has checked the range, so the conversion is exact.
		v := uint32(m.MTU.ValueInt64())
		s.MTU = &v
	}
	return s
}

func (r *interfaceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan interfaceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	set := configuredSettings(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.Name.ValueString()

	var before, after *fsmodel.Interface
	if set.empty() {
		// Nothing to write: just read what is there.
		i, gone, ok := r.read(ctx, name, false, &resp.Diagnostics)
		if gone {
			resp.Diagnostics.AddError("Port not found", fmt.Sprintf("The switch has no interface named %q: its aggregate port does not exist. "+
				"Create it first (fsnetconf_aggregate_port; depends_on, so that it comes first in the same apply).", name))
		}
		if !ok {
			return
		}
		before, after = i, i
	} else {
		res, ok := r.write(ctx, name, "manage", set, &resp.Diagnostics)
		if !ok {
			return
		}
		before, _ = res.Before.Interface(name)
		after, _ = res.After.Interface(name)
	}

	orig := originalsOf(before)
	orig.ManagedDescription = set.Description != nil
	orig.ManagedEnable = set.Enable != nil
	orig.ManagedMTU = set.MTU != nil
	setOriginals(ctx, resp.Private, orig, &resp.Diagnostics)
	resp.Diagnostics.Append(resp.State.Set(ctx, interfaceState(name, after))...)
}

func (r *interfaceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state interfaceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	i, gone, ok := r.read(ctx, name, true, &resp.Diagnostics)
	if gone {
		dropGoneAggregateInterface(ctx, name, "its description, admin state and MTU", resp)
		return
	}
	if !ok {
		return
	}
	// After an import there is no record of the original values yet: what
	// is there now is what Delete will restore.
	if _, found := getOriginals(ctx, req.Private, &resp.Diagnostics); !found && !resp.Diagnostics.HasError() {
		setOriginals(ctx, resp.Private, originalsOf(i), &resp.Diagnostics)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, interfaceState(name, i))...)
}

func (r *interfaceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan, state interfaceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	set := configuredSettings(ctx, req.Config, &resp.Diagnostics)
	orig, found := getOriginals(ctx, req.Private, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.Name.ValueString()

	// Write only what is configured and differs from state.
	if set.Description != nil && !state.Description.IsNull() && state.Description.ValueString() == *set.Description {
		set.Description = nil
	}
	if set.Enable != nil && !state.Enable.IsNull() && state.Enable.ValueBool() == *set.Enable {
		set.Enable = nil
	}
	if set.MTU != nil && !state.MTU.IsNull() && state.MTU.ValueInt64() == int64(*set.MTU) {
		set.MTU = nil
	}
	after := (*fsmodel.Interface)(nil)
	if !set.empty() {
		res, ok := r.write(ctx, name, "update", set, &resp.Diagnostics)
		if !ok {
			return
		}
		after, _ = res.After.Interface(name)
		b, _ := res.Before.Interface(name)
		if !found {
			orig = originalsOf(b)
			found = true
		}
		// A setting written for the first time: its original is what the
		// switch had just before this write, which may differ from what it
		// had at Create (someone may have changed it on the CLI since).
		if set.Description != nil && !orig.ManagedDescription {
			orig.Description = b.Description
		}
		if set.Enable != nil && !orig.ManagedEnable {
			orig.Enable = b.Enable
		}
		if set.MTU != nil && !orig.ManagedMTU {
			orig.MTU = b.MTU
		}
	}
	if found {
		orig.ManagedDescription = orig.ManagedDescription || set.Description != nil
		orig.ManagedEnable = orig.ManagedEnable || set.Enable != nil
		orig.ManagedMTU = orig.ManagedMTU || set.MTU != nil
		setOriginals(ctx, resp.Private, orig, &resp.Diagnostics)
	}
	if after == nil {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, interfaceState(name, after))...)
}

// Delete restores the recorded values of the settings this resource
// managed. The port itself is not deleted (it cannot be).
func (r *interfaceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state interfaceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	orig, found := getOriginals(ctx, req.Private, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	if !found {
		resp.Diagnostics.AddWarning("No recorded original values",
			fmt.Sprintf("There is no record of what %s looked like before Terraform managed it, so nothing was restored. "+
				"The resource was removed from state; the port keeps its current settings.", name))
		return
	}
	var set interfaceSettings
	if orig.ManagedDescription {
		d := ""
		if orig.Description != nil {
			d = *orig.Description
		}
		set.Description = &d // "" removes the leaf
	}
	if orig.ManagedEnable && orig.Enable != nil {
		set.Enable = orig.Enable
	}
	// The original MTU is written back as a value, never removed: what
	// removing the MTU leaf does on the switch is not known.
	if orig.ManagedMTU && orig.MTU != nil {
		set.MTU = orig.MTU
	}
	if set.empty() {
		return
	}
	res, err := r.writeErr(ctx, name, "restore original values", set)
	if errors.Is(err, errAggregateInterfaceGone) {
		warnAggregateInterfaceGone(name, &resp.Diagnostics)
		return
	}
	r.report(name, "restore original values", res, err, &resp.Diagnostics)
}

// ImportState takes the port name: terraform import fsnetconf_interface.x TF0/5.
func (r *interfaceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if r.pd != nil {
		if err := r.pd.policy.CheckInterface(req.ID); err != nil {
			resp.Diagnostics.AddError(refusalTitle(err, "Port"), err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

// read reads one port's basic leaves. A refresh may be served from the
// batched snapshot (batch_reads).
// read returns name's settings. gone: name is an aggregate port's
// interface (Ag<N>) and the switch has none, because its group was deleted;
// nothing is added to diags then, the caller decides. A physical port that
// is not there is an error.
func (r *interfaceResource) read(ctx context.Context, name string, refresh bool, diags *diag.Diagnostics) (i *fsmodel.Interface, gone, ok bool) {
	data, err := r.pd.read(ctx, "fsnetconf_interface", refresh && r.pd.inSnapshotPort(name), fsmodel.FilterInterfaceBasics(name), diags)
	if err != nil {
		addNetconfError(diags, "Could not read port "+name, err)
		return nil, false, false
	}
	i, found := data.Interface(name)
	if !found {
		if normalize.IsAggregatePortName(name) {
			return nil, true, false
		}
		diags.AddError("Port not found", fmt.Sprintf("The switch returned no interface named %q.", name))
		return nil, false, false
	}
	return i, false, true
}

// write runs one transaction setting the non-nil fields of set on name.
func (r *interfaceResource) write(ctx context.Context, name, what string, set interfaceSettings, diags *diag.Diagnostics) (*netconf.Result, bool) {
	res, err := r.writeErr(ctx, name, what, set)
	return res, r.report(name, what, res, err, diags)
}

// report adds the outcome of writeErr to diags and returns whether it
// succeeded.
func (r *interfaceResource) report(name, what string, res *netconf.Result, err error, diags *diag.Diagnostics) bool {
	var invalid *invalidChangeError
	switch {
	case errors.As(err, &invalid):
		diags.AddError(invalid.title, invalid.err.Error())
		return false
	case err != nil:
		addNetconfError(diags, fmt.Sprintf("Could not %s on %s", what, name), err)
		return false
	}
	addWarnings(diags, "fsnetconf_interface", res.Warnings)
	return true
}

// invalidChangeError is a change refused before anything is sent: an MTU
// out of range, or an edit the builder refuses.
type invalidChangeError struct {
	title string
	err   error
}

func (e *invalidChangeError) Error() string { return e.err.Error() }
func (e *invalidChangeError) Unwrap() error { return e.err }

// writeErr is write without the diagnostics: its error wraps
// errAggregateInterfaceGone when name is an aggregate port's interface that
// is not on the switch, so that a destroy can tell that apart.
func (r *interfaceResource) writeErr(ctx context.Context, name, what string, set interfaceSettings) (*netconf.Result, error) {
	desc, enable, mtu := set.Description, set.Enable, set.MTU
	if mtu != nil {
		// Checked at plan time already; again here, so a restored or
		// out-of-band value cannot slip past (the wire guard checks a third time).
		if err := sandbox.CheckMTU(int64(*mtu)); err != nil {
			return nil, &invalidChangeError{"Invalid MTU", err}
		}
	}
	edit, err := fsmodel.EditInterface(fsmodel.InterfaceEdit{Name: name, Description: desc, Enable: enable, MTU: mtu})
	if err != nil {
		return nil, &invalidChangeError{"Invalid change", err}
	}
	return r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_interface %s: %s", name, what),
		Filter:  fsmodel.FilterInterfaceBasics(name),
		Precondition: func(before *fsmodel.Data) error {
			if _, ok := before.Interface(name); !ok {
				return interfaceMissing(name, fmt.Errorf("the switch has no interface named %q", name))
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			i, ok := after.Interface(name)
			if !ok {
				return fmt.Errorf("%s is not in running", name)
			}
			if desc != nil && derefString(i.Description) != *desc { // absent == ""
				return fmt.Errorf("%s description reads back as %q, want %q", name, derefString(i.Description), *desc)
			}
			if enable != nil && (i.Enable == nil || *i.Enable != *enable) {
				return fmt.Errorf("%s enable reads back as %v, want %v", name, boolString(i.Enable), *enable)
			}
			if mtu != nil && (i.MTU == nil || *i.MTU != *mtu) {
				return fmt.Errorf("%s mtu reads back as %s, want %d", name, uint32String(i.MTU), *mtu)
			}
			return nil
		},
	})
}

func interfaceState(name string, i *fsmodel.Interface) *interfaceModel {
	return &interfaceModel{
		Name:        types.StringValue(name),
		Description: types.StringValue(derefString(i.Description)),
		Enable:      boolPtrValue(i.Enable),
		MTU:         uint32PtrValue(i.MTU),
	}
}

func boolString(p *bool) string {
	if p == nil {
		return "absent"
	}
	return fmt.Sprint(*p)
}

// privateState is the part of the framework's private-state API used here
// (resp.Private in Create/Read/Update).
type privateState interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

type privateGetter interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
}

func getOriginals(ctx context.Context, p privateGetter, diags *diag.Diagnostics) (interfaceOriginals, bool) {
	var o interfaceOriginals
	if p == nil {
		return o, false
	}
	b, d := p.GetKey(ctx, privateOriginalsKey)
	diags.Append(d...)
	if len(b) == 0 {
		return o, false
	}
	if err := json.Unmarshal(b, &o); err != nil {
		diags.AddError("Corrupt private state", "Could not decode the recorded original values: "+err.Error())
		return o, false
	}
	return o, true
}

func setOriginals(ctx context.Context, p privateState, o interfaceOriginals, diags *diag.Diagnostics) {
	b, err := json.Marshal(o)
	if err != nil {
		diags.AddError("Internal error", err.Error())
		return
	}
	diags.Append(p.SetKey(ctx, privateOriginalsKey, b)...)
}

// portDescription starts a port resource's description: "<what> port (any
// port not in `protected_interfaces`)."
func portDescription(what string) string {
	return what + " port (any port not in `protected_interfaces`)."
}

// portNameDescription describes a port resource's name attribute.
func portNameDescription() string {
	return "NETCONF short port name, e.g. `TF0/5`, `Hu0/49`, or `Ag10` for an aggregate port, not in `protected_interfaces`."
}
