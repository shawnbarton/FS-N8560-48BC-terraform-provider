package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
)

var (
	_ resource.ResourceWithConfigure   = &interfaceSpeedResource{}
	_ resource.ResourceWithImportState = &interfaceSpeedResource{}
	_ resource.ResourceWithModifyPlan  = &interfaceSpeedResource{}
)

// newInterfaceSpeedResource is resource "fsnetconf_interface_speed": the
// speed of one 100G port, Hu0/49-Hu0/56.
//
// Unlike an SFP28 port, a 100G port has a speed of its own, the CLI's
// per-port `speed`, and the switch accepts OpenConfig's port-speed on it.
// The provider writes 40G or 100G, the two speeds the switch accepts there.
// With no `speed` line a port reads 100G, so a port that already reads the
// wanted speed is not written. Destroying the resource removes the leaf, so
// the switch shows its default again; the read-back must show 100G or the
// commit is undone.
func newInterfaceSpeedResource() resource.Resource { return &interfaceSpeedResource{} }

type interfaceSpeedResource struct {
	pd *providerData
}

type interfaceSpeedModel struct {
	Name  types.String `tfsdk:"name"`
	Speed types.String `tfsdk:"speed"`
}

// errInterfaceSpeedAlready marks a write whose port is already at the
// speed: nothing is written, so the link does not bounce for nothing.
var errInterfaceSpeedAlready = errors.New("the port is already at that speed")

func (r *interfaceSpeedResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_interface_speed"
}

func (r *interfaceSpeedResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The speed of one 100G port (`Hu0/49` … `Hu0/56`), the CLI's per-port `speed`. A change takes the " +
			"link down while it renegotiates. Destroying the resource removes the setting, so the port is at the switch's " +
			"default again (it reads 100G).",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "NETCONF short name of a 100G port, e.g. `Hu0/49`. Changing it replaces the resource.",
				Validators:          []validator.String{interfaceNameValidator(true), interfaceSpeedValidator{}},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"speed": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "`\"40G\"` or `\"100G\"` (OpenConfig `SPEED_40GB`, `SPEED_100GB`), as the CLI spells them.",
				Validators:          []validator.String{stringOneOf(fsmodel.HundredGigSpeedNames()...)},
			},
		},
	}
}

func (r *interfaceSpeedResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan checks the port with the provider block's policy, and warns
// at every plan that may change the speed: the link goes down while it
// renegotiates.
func (r *interfaceSpeedResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var state *interfaceSpeedModel
	if !req.State.Raw.IsNull() {
		state = &interfaceSpeedModel{}
		resp.Diagnostics.Append(req.State.Get(ctx, state)...)
	}
	if req.Plan.Raw.IsNull() { // destroy
		if state != nil && !resp.Diagnostics.HasError() && r.pd != nil {
			if err := r.pd.policy.CheckInterfaceSpeed(state.Name.ValueString()); err != nil {
				refuseDestroyIfNotAllowed(r.pd, err, "Port", &resp.Diagnostics)
				return
			}
		}
		if state != nil && !resp.Diagnostics.HasError() && state.Speed.ValueString() != fsmodel.DefaultHundredGigSpeed {
			resp.Diagnostics.AddWarning("Speed change: the link goes down",
				fmt.Sprintf("Destroying this resource returns %s to the switch's default speed, %s. Its link goes down while it renegotiates.",
					state.Name.ValueString(), fsmodel.DefaultHundredGigSpeed))
		}
		return
	}
	var plan interfaceSpeedModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Name.IsUnknown() {
		return
	}
	name := plan.Name.ValueString()
	if r.pd != nil {
		if err := r.pd.policy.CheckInterfaceSpeed(name); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("name"), refusalTitle(err, "Port"), err.Error())
			return
		}
	}
	switch {
	case plan.Speed.IsUnknown():
		resp.Diagnostics.AddWarning("Speed change: the link goes down",
			fmt.Sprintf("The speed of %s is not known until apply. If it changes, the link goes down while it renegotiates.", name))
	case state == nil:
		resp.Diagnostics.AddWarning("Speed change: the link goes down",
			fmt.Sprintf("If %s is not already at %s, setting it takes the link down while it renegotiates.", name, plan.Speed.ValueString()))
	case state.Speed.ValueString() != plan.Speed.ValueString():
		resp.Diagnostics.AddWarning("Speed change: the link goes down",
			fmt.Sprintf("Changing %s from %s to %s takes the link down while it renegotiates.", name, state.Speed.ValueString(), plan.Speed.ValueString()))
	}
}

// Create sets the speed, unless the port already reads it.
func (r *interfaceSpeedResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan interfaceSpeedModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.write(ctx, plan.Name.ValueString(), plan.Speed.ValueString(), "set", &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *interfaceSpeedResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state interfaceSpeedModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	data, err := r.pd.read(ctx, "fsnetconf_interface_speed", false, fsmodel.FilterPortSpeed(name), &resp.Diagnostics)
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not read the speed of "+name, err)
		return
	}
	speed, managed, err := hundredGigSpeed(data, name)
	if err != nil {
		resp.Diagnostics.AddError("Unexpected port speed", err.Error()+" Stop and check the switch.")
		return
	}
	if !managed {
		// Set on the CLI, most likely. Reported as drift: the plan shows it,
		// and an apply writes the configured speed over it.
		resp.Diagnostics.AddWarning("Port speed changed outside Terraform",
			fmt.Sprintf("%s reads as port-speed %s, a speed this provider does not write (only %s). The plan sets it back to the configured speed.",
				name, speed, strings.Join(fsmodel.HundredGigSpeedNames(), ", ")))
	}
	state.Speed = types.StringValue(speed)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update can only change the speed (another port replaces the resource).
func (r *interfaceSpeedResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan interfaceSpeedModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.write(ctx, plan.Name.ValueString(), plan.Speed.ValueString(), "change", &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete removes the port's port-speed, so the switch shows its default
// again (no `speed` line; it reads 100G). The read-back must show 100G, or
// the commit is undone.
func (r *interfaceSpeedResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state interfaceSpeedModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	if err := r.pd.policy.CheckInterfaceSpeed(name); err != nil {
		resp.Diagnostics.AddError(refusalTitle(err, "Port"), err.Error())
		return
	}
	edit, err := fsmodel.EditPortSpeedRemove(name)
	if err != nil {
		resp.Diagnostics.AddError("Invalid change", err.Error())
		return
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_interface_speed %s: back to the switch default", name),
		Filter:  fsmodel.FilterPortSpeed(name),
		Edit:    edit,
		Verify: func(after *fsmodel.Data) error {
			now, _, err := hundredGigSpeed(after, name)
			if err != nil {
				return err
			}
			if now != fsmodel.DefaultHundredGigSpeed {
				return fmt.Errorf("after removing its port-speed, %s reads %s, not the default %s", name, now, fsmodel.DefaultHundredGigSpeed)
			}
			return nil
		},
	})
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not return "+name+" to the switch's default speed", err)
		return
	}
	addWarnings(&resp.Diagnostics, "fsnetconf_interface_speed", res.Warnings)
}

// ImportState takes the port name: terraform import
// fsnetconf_interface_speed.x Hu0/49. Read then fills in the speed.
func (r *interfaceSpeedResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if r.pd != nil {
		if err := r.pd.policy.CheckInterfaceSpeed(req.ID); err != nil {
			resp.Diagnostics.AddError(refusalTitle(err, "Port"), err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

// write sets name's speed in one confirmed commit, unless it already reads
// it. It reports whether it succeeded.
func (r *interfaceSpeedResource) write(ctx context.Context, name, speed, what string, diags *diag.Diagnostics) bool {
	// Checked at plan time already; again here, with the same policy, so
	// that nothing reaches the switch on a stale plan (the wire guard checks
	// the XML a third time).
	if err := r.pd.policy.CheckInterfaceSpeed(name); err != nil {
		diags.AddError(refusalTitle(err, "Port"), err.Error())
		return false
	}
	edit, err := fsmodel.EditInterfaceSpeed(name, speed)
	if err != nil {
		diags.AddError("Invalid change", err.Error())
		return false
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_interface_speed %s: %s %s", name, what, speed),
		Filter:  fsmodel.FilterPortSpeed(name),
		Precondition: func(before *fsmodel.Data) error {
			now, _, err := hundredGigSpeed(before, name)
			if err != nil {
				return err
			}
			if now == speed {
				return errInterfaceSpeedAlready
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			now, _, err := hundredGigSpeed(after, name)
			if err != nil {
				return err
			}
			if now != speed {
				return fmt.Errorf("%s reads back at %s, want %s", name, now, speed)
			}
			return nil
		},
	})
	if errors.Is(err, errInterfaceSpeedAlready) {
		tflog.Debug(ctx, "fsnetconf_interface_speed: already at the speed, nothing written", map[string]any{"port": name, "speed": speed})
		return true
	}
	if err != nil {
		addNetconfError(diags, fmt.Sprintf("Could not %s the speed of %s", what, name), err)
		return false
	}
	addWarnings(diags, "fsnetconf_interface_speed", res.Warnings)
	return true
}

// hundredGigSpeed returns the speed a 100G port reads as in data: the CLI's
// spelling for a speed the provider writes ("40G", "100G", managed), or
// else the value as read (e.g. "SPEED_10GB", set on the CLI), so that it
// shows as drift. It is an error if the port is missing or has no
// port-speed.
func hundredGigSpeed(data *fsmodel.Data, name string) (speed string, managed bool, err error) {
	ps, ok := data.PortSpeed(name)
	switch {
	case !ok:
		return "", false, fmt.Errorf("the switch returned no OpenConfig interface named %q", name)
	case ps.Speed == nil:
		return "", false, fmt.Errorf("%s has no ethernet/config/port-speed", name)
	}
	if speed, ok := fsmodel.HundredGigSpeedName(*ps.Speed); ok {
		return speed, true, nil
	}
	return *ps.Speed, false, nil
}

// interfaceSpeedValidator checks the port against planPolicy at validation
// time: a 100G port.
type interfaceSpeedValidator struct{}

func (v interfaceSpeedValidator) Description(context.Context) string {
	return "a 100G port, Hu0/49 to Hu0/56"
}

func (v interfaceSpeedValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v interfaceSpeedValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := planPolicy.CheckInterfaceSpeed(req.ConfigValue.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, refusalTitle(err, "Port"), err.Error())
	}
}
