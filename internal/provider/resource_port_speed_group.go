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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

var (
	_ resource.ResourceWithConfigure   = &portSpeedGroupResource{}
	_ resource.ResourceWithImportState = &portSpeedGroupResource{}
	_ resource.ResourceWithModifyPlan  = &portSpeedGroupResource{}
)

// newPortSpeedGroupResource is resource "fsnetconf_port_speed_group": the
// speed of one group of four SFP28 ports.
//
// On this switch an SFP28 port's speed is a setting of its group of four
// (TF0/5-TF0/8 is one), so the resource manages a whole group, and lists
// all four ports so that whoever reads the configuration sees what a speed
// change touches. The speed is written through the one OpenConfig leaf the
// provider uses, ethernet/config/port-speed, on all four ports in one
// confirmed commit. Destroying the resource returns the group to the
// switch's default, 25G.
func newPortSpeedGroupResource() resource.Resource { return &portSpeedGroupResource{} }

type portSpeedGroupResource struct {
	pd *providerData
}

type portSpeedGroupModel struct {
	Ports types.List   `tfsdk:"ports"`
	Speed types.String `tfsdk:"speed"`
}

// errSpeedAlready marks a write whose group is already at the speed: nothing
// is written, so the links do not bounce for nothing.
var errSpeedAlready = errors.New("the group is already at that speed")

func (r *portSpeedGroupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_port_speed_group"
}

func (r *portSpeedGroupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The speed of one group of four SFP28 ports. On this switch the speed of an SFP28 port is set for its " +
			"whole group (TF0/5-TF0/8 is one), so a change takes all four links down while they renegotiate. " +
			"Destroying the resource returns the group to the switch's default, 25G. **Current firmware refuses this write**: " +
			"its NETCONF handler rejects an SFP28 port's speed, whatever the form; set it on the CLI. The resource is for " +
			"firmware that accepts the write.",
		Attributes: map[string]schema.Attribute{
			"ports": schema.ListAttribute{
				ElementType: types.StringType,
				Required:    true,
				MarkdownDescription: "The four ports of the group, in order, as NETCONF short names: " +
					"`[\"TF0/5\", \"TF0/6\", \"TF0/7\", \"TF0/8\"]`. Changing them replaces the resource. " +
					"Any group of TF0/1-TF0/48 with no protected port.",
				Validators:    []validator.List{speedGroupValidator{}},
				PlanModifiers: []planmodifier.List{listplanmodifier.RequiresReplace()},
			},
			"speed": schema.StringAttribute{
				Required: true,
				MarkdownDescription: "The group's speed, spelled as on the CLI: `\"1000\"`, `\"10G\"` or `\"25G\"` " +
					"(OpenConfig `SPEED_1GB`, `SPEED_10GB`, `SPEED_25GB`).",
				Validators: []validator.String{stringOneOf(fsmodel.PortSpeedNames()...)},
			},
		},
	}
}

func (r *portSpeedGroupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan repeats the group check with the provider block's protections,
// and warns at every plan that changes the speed: the group's four links go
// down while they renegotiate.
func (r *portSpeedGroupResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var state *portSpeedGroupModel
	if !req.State.Raw.IsNull() {
		state = &portSpeedGroupModel{}
		resp.Diagnostics.Append(req.State.Get(ctx, state)...)
	}
	if req.Plan.Raw.IsNull() { // destroy
		if state != nil && !resp.Diagnostics.HasError() {
			ports := listStrings(ctx, state.Ports, &resp.Diagnostics)
			if r.pd != nil && len(ports) > 0 {
				if err := r.pd.policy.CheckSpeedGroup(ports); err != nil {
					refuseDestroyIfNotAllowed(r.pd, err, "Speed group", &resp.Diagnostics)
					return
				}
			}
			if state.Speed.ValueString() != fsmodel.DefaultPortSpeed && len(ports) > 0 {
				resp.Diagnostics.AddWarning("Speed change: four links go down",
					fmt.Sprintf("Destroying this resource returns %s to the default speed, %s. All four links go down while they renegotiate.",
						groupLabel(ports), fsmodel.DefaultPortSpeed))
			}
		}
		return
	}
	var plan portSpeedGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Ports.IsUnknown() {
		return
	}
	ports := listStrings(ctx, plan.Ports, &resp.Diagnostics)
	if ports == nil {
		return
	}
	if r.pd != nil {
		if err := r.pd.policy.CheckSpeedGroup(ports); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("ports"), refusalTitle(err, "Speed group"), err.Error())
			return
		}
	}
	switch {
	case plan.Speed.IsUnknown():
		resp.Diagnostics.AddWarning("Speed change: four links go down",
			fmt.Sprintf("The speed of %s is not known until apply. If it changes, all four links go down while they renegotiate.", groupLabel(ports)))
	case state == nil:
		resp.Diagnostics.AddWarning("Speed change: four links go down",
			fmt.Sprintf("If %s is not already at %s, setting it takes all four links down while they renegotiate.", groupLabel(ports), plan.Speed.ValueString()))
	case state.Speed.ValueString() != plan.Speed.ValueString():
		resp.Diagnostics.AddWarning("Speed change: four links go down",
			fmt.Sprintf("Changing %s from %s to %s takes all four links down while they renegotiate.", groupLabel(ports), state.Speed.ValueString(), plan.Speed.ValueString()))
	}
}

func (r *portSpeedGroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan portSpeedGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	ports := listStrings(ctx, plan.Ports, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.write(ctx, ports, plan.Speed.ValueString(), "set", &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Read refreshes the speed. The four ports must agree; the CLI cannot make
// them differ, so if they do, the resource stops rather than guess.
func (r *portSpeedGroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state portSpeedGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	ports := listStrings(ctx, state.Ports, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	data, err := r.pd.read(ctx, "fsnetconf_port_speed_group", false, fsmodel.FilterPortSpeed(ports...), &resp.Diagnostics)
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not read the speed of "+groupLabel(ports), err)
		return
	}
	speed, err := groupSpeed(data, ports)
	if err != nil {
		resp.Diagnostics.AddError("Unexpected port speed", err.Error()+" Stop and check the switch.")
		return
	}
	state.Speed = types.StringValue(speed)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// Update can only change the speed (other ports replace the resource).
func (r *portSpeedGroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan portSpeedGroupModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	ports := listStrings(ctx, plan.Ports, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	if !r.write(ctx, ports, plan.Speed.ValueString(), "change", &resp.Diagnostics) {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// Delete returns the group to the switch's default speed, 25G, which writes
// no line in the running configuration.
func (r *portSpeedGroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state portSpeedGroupModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	ports := listStrings(ctx, state.Ports, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	r.write(ctx, ports, fsmodel.DefaultPortSpeed, "restore the default", &resp.Diagnostics)
}

// ImportState takes the group's first port: terraform import
// fsnetconf_port_speed_group.x TF0/5. Read then fills in the speed.
func (r *portSpeedGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	group, ok := normalize.SpeedGroup(req.ID)
	if !ok || group[0] != req.ID {
		hint := ""
		if ok {
			hint = fmt.Sprintf(" (for this group, %q)", group[0])
		}
		resp.Diagnostics.AddError("Invalid import ID",
			fmt.Sprintf("Expected the first port of a speed group, such as TF0/5%s, got %q.", hint, req.ID))
		return
	}
	if r.pd != nil {
		if err := r.pd.policy.CheckSpeedGroup(group); err != nil {
			resp.Diagnostics.AddError(refusalTitle(err, "Speed group"), err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("ports"), group)...)
}

// write sets the speed of the group in one confirmed commit, unless it is
// already there. It reports whether it succeeded.
func (r *portSpeedGroupResource) write(ctx context.Context, ports []string, speed, what string, diags *diag.Diagnostics) bool {
	// Checked at plan time already; again here, with the same policy, so
	// that nothing reaches the switch on a stale plan (the wire guard checks
	// the XML a third time).
	if err := r.pd.policy.CheckSpeedGroup(ports); err != nil {
		diags.AddError(refusalTitle(err, "Speed group"), err.Error())
		return false
	}
	edit, err := fsmodel.EditPortSpeed(ports, speed)
	if err != nil {
		diags.AddError("Invalid change", err.Error())
		return false
	}
	group := groupLabel(ports)
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_port_speed_group %s: %s %s", group, what, speed),
		Filter:  fsmodel.FilterPortSpeed(ports...),
		Precondition: func(before *fsmodel.Data) error {
			now, err := groupSpeed(before, ports)
			if err != nil {
				return err
			}
			if now == speed {
				return errSpeedAlready
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			now, err := groupSpeed(after, ports)
			if err != nil {
				return err
			}
			if now != speed {
				return fmt.Errorf("%s reads back at %s, want %s", group, now, speed)
			}
			return nil
		},
	})
	if errors.Is(err, errSpeedAlready) {
		tflog.Debug(ctx, "fsnetconf_port_speed_group: already at the speed, nothing written", map[string]any{"group": group, "speed": speed})
		return true
	}
	if err != nil {
		addNetconfError(diags, fmt.Sprintf("Could not %s the speed of %s", what, group), explainSpeedRefused(err))
		return false
	}
	addWarnings(diags, "fsnetconf_port_speed_group", res.Warnings)
	return true
}

// groupSpeed returns the speed (CLI spelling) the four ports read as in
// data. It is an error if a port is missing, has no port-speed, reads as a
// speed the provider does not manage, or if the four disagree.
func groupSpeed(data *fsmodel.Data, ports []string) (string, error) {
	speed := ""
	var seen []string
	for _, p := range ports {
		ps, ok := data.PortSpeed(p)
		switch {
		case !ok:
			return "", fmt.Errorf("the switch returned no OpenConfig interface named %q", p)
		case ps.Speed == nil:
			return "", fmt.Errorf("%s has no ethernet/config/port-speed", p)
		}
		name, ok := fsmodel.PortSpeedName(*ps.Speed)
		if !ok {
			return "", fmt.Errorf("%s reads as port-speed %q, which the provider does not manage (only %s)",
				p, *ps.Speed, strings.Join(fsmodel.PortSpeedIdentities(), ", "))
		}
		seen = append(seen, p+" "+name)
		if speed == "" {
			speed = name
		} else if name != speed {
			return "", fmt.Errorf("the ports of one speed group read different speeds (%s); the switch sets them together", strings.Join(seen, ", "))
		}
	}
	return speed, nil
}

// speedRefused is FSOS's refusal, at <commit>, of a port-speed write on an
// SFP28 port: "Interface TF0/5 do not support port speed".
const speedRefused = "do not support port speed"

// explainSpeedRefused adds what that refusal means to err.
func explainSpeedRefused(err error) error {
	var e *netconf.Error
	if !errors.As(err, &e) || e.Kind != netconf.KindRPC || !strings.Contains(e.Msg, speedRefused) {
		return err
	}
	c := *e
	c.Msg += "\n\nThis switch's firmware refuses to set the speed of these ports over NETCONF in every form: " +
		"through the candidate or straight to running, one port or the whole group. It reads the speed correctly. " +
		"Set the speed on the switch's CLI instead: `port speed-mode` on one port of the group, answering Y for all four."
	return &c
}

// groupLabel names a group in messages: "TF0/5-TF0/8".
func groupLabel(ports []string) string {
	if len(ports) == 0 {
		return "(no ports)"
	}
	return ports[0] + "-" + ports[len(ports)-1]
}

// listStrings converts a known list of strings; nil (with no diagnostic) if
// the list or an element is unknown or null.
func listStrings(ctx context.Context, l types.List, diags *diag.Diagnostics) []string {
	if l.IsNull() || l.IsUnknown() {
		return nil
	}
	var elems []types.String
	diags.Append(l.ElementsAs(ctx, &elems, false)...)
	out := make([]string, 0, len(elems))
	for _, e := range elems {
		if e.IsNull() || e.IsUnknown() {
			return nil
		}
		out = append(out, e.ValueString())
	}
	return out
}

// speedGroupValidator checks the ports against planPolicy at validation
// time, before the provider is configured (ModifyPlan checks the provider
// block's protections).
type speedGroupValidator struct{}

func (v speedGroupValidator) Description(context.Context) string {
	return "the four ports of one speed group, in order (for example TF0/5, TF0/6, TF0/7, TF0/8)"
}

func (v speedGroupValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v speedGroupValidator) ValidateList(ctx context.Context, req validator.ListRequest, resp *validator.ListResponse) {
	ports := listStrings(ctx, req.ConfigValue, &resp.Diagnostics)
	if ports == nil {
		return
	}
	if err := planPolicy.CheckSpeedGroup(ports); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid speed group", err.Error())
	}
}
