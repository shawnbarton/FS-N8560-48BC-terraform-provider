package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

var (
	_ resource.ResourceWithConfigure      = &memberResource{}
	_ resource.ResourceWithImportState    = &memberResource{}
	_ resource.ResourceWithModifyPlan     = &memberResource{}
	_ resource.ResourceWithValidateConfig = &memberResource{}
)

// newAggregatePortMemberResource is resource "fsnetconf_aggregate_port_member":
// one port in an aggregate port. Everything about the port's membership is
// written in one edit and one confirmed commit: FS aggregateports' member
// entry (the group and the LACP mode), the FS lacp augment (short_timeout)
// and, only when port_priority is set, OpenConfig LACP's entry for the port,
// where this switch keeps a member's port priority. If the switch refuses
// the OpenConfig write, the commit is refused, nothing changes, and the
// error names the leaf.
//
// Joining a group removes the port's switchport settings and MTU; leaving
// gives it the switch's defaults (access in VLAN 1, the default MTU), by
// FSOS's own doing, and shuts it down. The destroy takes the port out in up
// to three commits: the LACP settings reset, the member entry deleted, the
// port brought back up if it was up. The plan says so in a warning, like a
// switchport destroy. on_destroy = "fail" refuses the destroy.
func newAggregatePortMemberResource() resource.Resource { return &memberResource{} }

type memberResource struct {
	pd *providerData
}

type memberModel struct {
	Name          types.String `tfsdk:"name"`
	AggregatePort types.Int64  `tfsdk:"aggregate_port"`
	Mode          types.String `tfsdk:"mode"`
	ShortTimeout  types.Bool   `tfsdk:"short_timeout"`
	PortPriority  types.Int64  `tfsdk:"port_priority"`
	OnDestroy     types.String `tfsdk:"on_destroy"`
}

// errMemberGone marks a destroy whose port is no longer a member.
var errMemberGone = errors.New("the port is not a member of an aggregate port")

// errAlreadyUp marks a destroy's third step that finds the port up already:
// nothing to write.
var errAlreadyUp = errors.New("the port is up")

func (r *memberResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aggregate_port_member"
}

func (r *memberResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	ports := "a port, `TF0/1`-`TF0/48` or `Hu0/49`-`Hu0/56`, not in `protected_interfaces`"
	groups := "1-255"
	resp.Schema = schema.Schema{
		MarkdownDescription: "One port in an aggregate port (`fsnetconf_aggregate_port`), LACP (`active`, `passive`) or static. " +
			"**Joining removes the port's switchport settings and MTU; leaving gives it the switch's defaults** (access in VLAN 1, " +
			"the default MTU): give it its settings again in the same change. A member has no switchport settings of its own: " +
			"the group's apply to it. The switch shuts a port down as it leaves; the destroy brings it back up if it was up (`on_destroy`).",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "The port: " + ports + ". Changing it replaces the resource.",
				Validators:          []validator.String{memberNameValidator{}},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"aggregate_port": schema.Int64Attribute{
				Required: true,
				MarkdownDescription: "The group's number, " + groups + ". Use the group's `number` attribute " +
					"(`fsnetconf_aggregate_port.x.number`), so that Terraform creates the group first and deletes it last. Changing it replaces the resource.",
				Validators:    []validator.Int64{aggregateNumberValidator{}},
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"mode": schema.StringAttribute{
				Required: true,
				MarkdownDescription: "`active` (LACP, sends LACPDUs), `passive` (LACP, answers them) or `static` (no LACP: for ESXi's " +
					"standard virtual switch). Between `active` and `passive` the port is updated in place; to or from " +
					"`static` the resource is replaced (the port leaves the group and joins again).",
				Validators:    []validator.String{stringOneOf(fsmodel.LACPModes()...)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplaceIf(staticChange, "Changing to or from static replaces the resource.", "Changing to or from `static` replaces the resource.")},
			},
			"short_timeout": schema.BoolAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "LACP short timeout (`lacp short-timeout`: an LACPDU every second, a 3 s timeout, instead of 30 s and 90 s). " +
					"Only with `active` or `passive`. If not set it reads the switch's value (`false` by default); removing it from the " +
					"configuration leaves the switch as it is.",
				PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
			},
			"port_priority": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: fmt.Sprintf("LACP port priority, 0-%d (`lacp port-priority`; %d by default). Only with `active` or `passive`. "+
					"Written through OpenConfig, which on this switch keeps it in `lacp/interfaces/interface[name]/config/system-priority`; "+
					"if a firmware refuses it, nothing changes and the error says so. "+
					"Removing it from the configuration leaves the switch as it is; destroying the resource sets it back to %d.",
					fsmodel.MaxLACPPriority, fsmodel.DefaultLACPSystemPriority, fsmodel.DefaultLACPSystemPriority),
				Validators:    []validator.Int64{int64Between(0, fsmodel.MaxLACPPriority)},
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"on_destroy": schema.StringAttribute{
				Optional: true,
				Computed: true,
				Default:  stringdefault.StaticString(onDestroyRemove),
				MarkdownDescription: "What destroying this resource does. `remove` (default): the port leaves the group, in up to three " +
					"commits: an LACP member's short timeout and port priority are first set back to their defaults (false, " +
					"32768) if they differ; then its member entry is deleted, and the switch shuts the port down and gives it access in " +
					"VLAN 1 and the default MTU; then, if the port was up before, it is brought back up. Its description " +
					"and speed stay. `fail`: refuse the destroy and change nothing. Changing this setting writes nothing.",
				Validators: []validator.String{stringOneOf(onDestroyRemove, onDestroyFail)},
			},
		},
	}
}

// staticChange requires a replace when the mode changes to or from static:
// the member entry gains or loses its lacp-mode, and the port leaves LACP.
func staticChange(_ context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
	if req.StateValue.IsNull() || req.PlanValue.IsUnknown() {
		return
	}
	resp.RequiresReplace = (req.StateValue.ValueString() == fsmodel.LACPModeStatic) != (req.PlanValue.ValueString() == fsmodel.LACPModeStatic)
}

func (r *memberResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// ValidateConfig refuses LACP settings on a static member.
func (r *memberResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var m memberModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() || m.Mode.IsUnknown() || m.Mode.ValueString() != fsmodel.LACPModeStatic {
		return
	}
	for attr, set := range map[string]bool{"short_timeout": !m.ShortTimeout.IsNull(), "port_priority": !m.PortPriority.IsNull()} {
		if set {
			resp.Diagnostics.AddAttributeError(path.Root(attr), attr+" needs LACP",
				fmt.Sprintf("A static member (mode = \"static\") runs no LACP, so it has no %s. Remove it, or use mode \"active\" or \"passive\".", attr))
		}
	}
}

// ModifyPlan checks the port and its group with the provider block's
// policy, and says what joining and leaving do to the port.
func (r *memberResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var state *memberModel
	if !req.State.Raw.IsNull() {
		state = &memberModel{}
		if resp.Diagnostics.Append(req.State.Get(ctx, state)...); resp.Diagnostics.HasError() {
			return
		}
	}
	if req.Plan.Raw.IsNull() { // destroy
		r.warnDestroy(state, &resp.Diagnostics)
		return
	}
	var plan memberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Name.IsUnknown() || plan.AggregatePort.IsUnknown() {
		return
	}
	name, group := plan.Name.ValueString(), int(plan.AggregatePort.ValueInt64())
	if r.pd != nil {
		if err := r.pd.policy.CheckAggregateMember(name); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("name"), refusalTitle(err, "Port"), err.Error())
		}
		if err := r.pd.policy.CheckAggregatePort(group); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("aggregate_port"), refusalTitle(err, "Aggregate port"), err.Error())
		}
		if resp.Diagnostics.HasError() {
			return
		}
	}
	replace := len(resp.RequiresReplace) > 0
	if state != nil && replace && onDestroy(state.OnDestroy) == onDestroyFail {
		resp.Diagnostics.AddError("This change replaces the member resource, which needs a destroy",
			fmt.Sprintf("The change (another port, another group, or a mode to or from static) replaces the resource for %s, which first takes "+
				"%s out of %s, and this resource has on_destroy = \"fail\". Nothing was changed. Set on_destroy = \"remove\" first, or stop "+
				"managing the port without changing the switch (terraform state rm) and add a new resource.",
				state.Name.ValueString(), state.Name.ValueString(), normalize.AggregatePortName(int(state.AggregatePort.ValueInt64()))))
		return
	}
	if state != nil && replace {
		r.warnDestroy(state, &resp.Diagnostics)
	}
	if state == nil || replace {
		resp.Diagnostics.AddWarning(fmt.Sprintf("%s joins %s and loses its own switchport settings and MTU", name, normalize.AggregatePortName(group)),
			fmt.Sprintf("A port in an aggregate port has no switchport settings or MTU of its own: the switch removes them when %s joins, "+
				"and the group's (fsnetconf_interface_switchport and fsnetconf_interface on %s) apply instead. Do not manage "+
				"%s's switchport settings or MTU while it is a member.", name, normalize.AggregatePortName(group), name))
	}
}

// warnDestroy says what a destroy does: refused with on_destroy = "fail";
// otherwise the three steps of Delete, and what the switch does to a port
// that leaves its group. It refuses, at plan time, a
// destroy whose writes the policy would refuse at apply.
func (r *memberResource) warnDestroy(st *memberModel, diags *diag.Diagnostics) {
	if st == nil {
		return
	}
	name, group := st.Name.ValueString(), normalize.AggregatePortName(int(st.AggregatePort.ValueInt64()))
	if onDestroy(st.OnDestroy) == onDestroyFail {
		diags.AddWarning("Destroying this member resource will fail (on_destroy = \"fail\")",
			fmt.Sprintf("The apply will refuse to take %s out of %s and change nothing. To stop managing it without changing the switch, use "+
				"terraform state rm; or set on_destroy = \"remove\".", name, group))
		return
	}
	if r.pd != nil {
		err := r.pd.policy.CheckAggregateMember(name)
		if err == nil {
			err = r.pd.policy.CheckAggregatePort(int(st.AggregatePort.ValueInt64()))
		}
		if err == nil {
			err = r.pd.policy.CheckRestoreEnable(name)
		}
		if err != nil {
			refuseDestroyIfNotAllowed(r.pd, err, "Port", diags)
			return
		}
	}
	reset := ""
	if st.Mode.ValueString() != fsmodel.LACPModeStatic {
		reset = fmt.Sprintf("First, if %s's short timeout is on or its port priority is not %d, they are set back to those defaults "+
			"in a commit of their own, while it is still a member (the switch refuses them in the same commit as the leaving). ", name, fsmodel.DefaultLACPSystemPriority)
	}
	diags.AddWarning(fmt.Sprintf("Destroying takes %s out of %s", name, group),
		fmt.Sprintf("on_destroy = \"remove\": %s%s leaves %s. The switch shuts it down as it leaves, and gives it access "+
			"mode in VLAN 1 and the default MTU; its description and speed stay. If %s was up before, the provider "+
			"brings it back up in a further commit. Give the port its VLAN settings and MTU again in the same change if it needs them "+
			"(fsnetconf_interface_switchport, fsnetconf_interface).", reset, name, group, name))
}

// memberSettings are what one write sets. The member entry (group and
// mode) is written only with entry; group and mode are always the port's.
type memberSettings struct {
	group        int
	mode         string
	entry        bool
	shortTimeout *bool
	portPriority *uint32
}

// configuredMember returns the LACP settings the configuration (not the
// plan) sets.
func configuredMember(ctx context.Context, cfg tfsdk.Config, diags *diag.Diagnostics) (*bool, *uint32) {
	var m memberModel
	diags.Append(cfg.Get(ctx, &m)...)
	var st *bool
	var pp *uint32
	if !m.ShortTimeout.IsNull() && !m.ShortTimeout.IsUnknown() {
		v := m.ShortTimeout.ValueBool()
		st = &v
	}
	if !m.PortPriority.IsNull() && !m.PortPriority.IsUnknown() {
		v := uint32(m.PortPriority.ValueInt64())
		pp = &v
	}
	return st, pp
}

func (r *memberResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan memberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	st, pp := configuredMember(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.Name.ValueString()
	set := memberSettings{group: int(plan.AggregatePort.ValueInt64()), mode: plan.Mode.ValueString(), entry: true, shortTimeout: st, portPriority: pp}
	after, ok := r.write(ctx, name, "join", set, true, &resp.Diagnostics)
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, memberState(name, after, plan.OnDestroy))...)
}

func (r *memberResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state memberModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	// The OpenConfig entry is read only for an LACP member: a static one
	// has none, and the read is not needed.
	lacp := state.Mode.ValueString() != fsmodel.LACPModeStatic
	data, err := r.pd.read(ctx, "fsnetconf_aggregate_port_member", false, memberFilter(name, 0, lacp), &resp.Diagnostics)
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not read the aggregate port membership of "+name, err)
		return
	}
	if _, ok := data.AggregateMember(name); !ok {
		resp.Diagnostics.AddWarning("Port no longer in an aggregate port",
			fmt.Sprintf("%s is in no aggregate port (removed outside Terraform?). The plan adds it again.", name))
		resp.State.RemoveResource(ctx)
		return
	}
	m := memberState(name, data, types.StringValue(onDestroy(state.OnDestroy)))
	if mode := m.Mode.ValueString(); !slices.Contains(fsmodel.LACPModes(), mode) {
		resp.Diagnostics.AddWarning("Unexpected LACP mode", fmt.Sprintf("%s reads lacp-mode %q, which this provider does not write. The plan sets the configured mode.", name, mode))
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, m)...)
}

func (r *memberResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan, state memberModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	st, pp := configuredMember(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	name := plan.Name.ValueString()
	set := memberSettings{group: int(plan.AggregatePort.ValueInt64()), mode: plan.Mode.ValueString(), shortTimeout: st, portPriority: pp}
	// active <-> passive (to or from static replaces the resource).
	set.entry = plan.Mode.ValueString() != state.Mode.ValueString()
	if st != nil && !state.ShortTimeout.IsNull() && state.ShortTimeout.ValueBool() == *st {
		set.shortTimeout = nil
	}
	if pp != nil && !state.PortPriority.IsNull() && state.PortPriority.ValueInt64() == int64(*pp) {
		set.portPriority = nil
	}
	if !set.entry && set.shortTimeout == nil && set.portPriority == nil {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...) // on_destroy, or nothing
		return
	}
	after, ok := r.write(ctx, name, "update", set, false, &resp.Diagnostics)
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, memberState(name, after, plan.OnDestroy))...)
}

// Delete applies on_destroy: "fail" refuses; "remove" takes the port out of
// its group, in sequential sessions, never two at once:
//
//  0. one filtered read: the member entry, the port's enable and, for an
//     LACP member, its lacp augment and OpenConfig LACP entry. A port in no
//     group: a warning, nothing written.
//  1. only if an LACP member's short timeout is on or its port priority is
//     not 32768: one commit setting them back (merged false and 32768),
//     while the port is still a member. The switch refuses the short
//     timeout's removal in the same edit as the member delete, and keeps it
//     on a port that left.
//  2. one commit deleting the member entry by its name alone. The switch
//     shuts the port down as it leaves.
//  3. only if the port was up before step 2 and reads down after it: one
//     commit of <enable>true</enable> and nothing else. The value put back
//     is the one read just before, never one of this resource's own, so it
//     never disagrees with an fsnetconf_interface that manages enable.
//
// If step 2 or 3 fails after an earlier step committed, the error says
// what is committed. Terraform then keeps the resource in its state; the
// next refresh reads the port and drops the resource once it is in no
// group.
func (r *memberResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state memberModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	number := int(state.AggregatePort.ValueInt64())
	group := normalize.AggregatePortName(number)
	if onDestroy(state.OnDestroy) == onDestroyFail {
		resp.Diagnostics.AddError("Destroy refused (on_destroy = \"fail\")",
			fmt.Sprintf("Nothing was changed: %s stays in %s. This member resource has on_destroy = \"fail\".\n\n"+
				"To stop managing the port without changing the switch, run\n  terraform state rm <resource address>\n"+
				"To take it out of the group instead, set on_destroy = \"remove\" and apply, then destroy.", name, group))
		return
	}
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	// Checked at plan time already; again here, before anything is sent,
	// for every write the destroy may need.
	for _, err := range []error{r.pd.policy.CheckAggregateMember(name), r.pd.policy.CheckAggregatePort(number), r.pd.policy.CheckRestoreEnable(name)} {
		if err != nil {
			resp.Diagnostics.AddError(refusalTitle(err, "Port"), err.Error())
			return
		}
	}
	diags := &resp.Diagnostics
	lacp := state.Mode.ValueString() != fsmodel.LACPModeStatic

	// 0. What is there.
	data, err := r.pd.read(ctx, "fsnetconf_aggregate_port_member", false, leaveReadFilter(name, lacp), diags)
	if err != nil {
		addNetconfError(diags, fmt.Sprintf("Could not read %s before taking it out of %s", name, group), err)
		return
	}
	if _, ok := data.AggregateMember(name); !ok {
		diags.AddWarning("Port already out of its aggregate port", fmt.Sprintf("%s was in no aggregate port; nothing was changed.", name))
		return
	}
	if err := stillMemberOf(data, name, number, lacp); err != nil {
		diags.AddError(fmt.Sprintf("Could not take %s out of %s", name, group), err.Error()+"; nothing was changed. Run terraform plan again.")
		return
	}

	// 1. The LACP settings back to their defaults, while still a member.
	var reset []string
	if lacp {
		var ok bool
		if reset, ok = r.resetLACP(ctx, name, number, data, diags); !ok {
			return
		}
	}

	// 2. Out of the group.
	res, err := r.leave(ctx, name, number)
	committed := ""
	if len(reset) > 0 {
		committed = fmt.Sprintf("Committed before this, in a commit of its own: %s's %s, set back to the defaults. ", name, strings.Join(reset, " and "))
	}
	if errors.Is(err, errMemberGone) {
		diags.AddWarning("Port already out of its aggregate port",
			strings.TrimSpace(fmt.Sprintf("%s was in no aggregate port when it was to leave %s; nothing more was changed. %s", name, group, committed)))
		return
	}
	if err != nil {
		addNetconfError(diags, fmt.Sprintf("Could not take %s out of %s", name, group), withNote(err,
			committed+"Terraform keeps this member resource in its state: the next plan reads the port again, and proposes taking it "+
				"out of its group again if it is still a member."))
		return
	}
	addWarnings(diags, "fsnetconf_aggregate_port_member", res.Warnings)

	// 3. Back up, if it was up before and came out down.
	before, _ := res.Before.Interface(name)
	after, _ := res.After.Interface(name)
	wasUp := before != nil && before.Enable != nil && *before.Enable
	downNow := after != nil && after.Enable != nil && !*after.Enable
	tflog.Debug(ctx, "fsnetconf_aggregate_port_member: left the group", map[string]any{
		"port": name, "group": group, "enable_before": boolString(enableOf(before)), "enable_after": boolString(enableOf(after)),
	})
	if !wasUp || !downNow {
		return
	}
	up, err := r.bringUp(ctx, name)
	if errors.Is(err, errAlreadyUp) {
		return
	}
	if err != nil {
		left := "it is in no aggregate port, access in VLAN 1 with the default MTU"
		if len(reset) > 0 {
			left += ", its " + strings.Join(reset, " and ") + " set back to the defaults first"
		}
		addNetconfError(diags, fmt.Sprintf("%s is out of %s, but came out shut down and could not be brought back up", name, group), withNote(err,
			fmt.Sprintf("Committed: %s left %s (%s). The switch shut it down as it left, and the commit that was "+
				"to bring it back up failed (above), so %s is down. Terraform keeps this member resource in its state; the next refresh "+
				"finds %s in no aggregate port and drops it. To bring the port up: with an fsnetconf_interface for %s that sets "+
				"enable = true, the next plan shows enable changing from false to true; otherwise no shutdown on the CLI.",
				name, group, left, name, name, name)))
		return
	}
	addWarnings(diags, "fsnetconf_aggregate_port_member", up.Warnings)
}

// leaveReadFilter is step 0's read: the member entry and the port's enable,
// and for an LACP member its lacp augment and OpenConfig port priority.
func leaveReadFilter(name string, lacp bool) string {
	f := fsmodel.FilterAggregatePorts(fsmodel.AggregateFilter{Members: []string{name}})
	if !lacp {
		return f + fsmodel.FilterInterfaceEnable(name)
	}
	return f + fsmodel.FilterInterfaceEnableLACP(name) + fsmodel.FilterLACP(false, name)
}

// enableFilter is the read of steps 2 and 3: the member entry and enable.
func enableFilter(name string) string {
	return fsmodel.FilterAggregatePorts(fsmodel.AggregateFilter{Members: []string{name}}) + fsmodel.FilterInterfaceEnable(name)
}

// stillMemberOf returns nil if data shows name in group number, with an
// LACP mode if lacp (static otherwise): what the state says.
func stillMemberOf(data *fsmodel.Data, name string, number int, lacp bool) error {
	m, ok := data.AggregateMember(name)
	if !ok {
		return errMemberGone
	}
	if m.APNumber == nil || int(*m.APNumber) != number {
		return fmt.Errorf("%s is in aggregate port %s, not %s as the state says (changed outside Terraform?)", name, uint32String(m.APNumber),
			normalize.AggregatePortName(number))
	}
	if mode, _ := m.Mode(); (mode != fsmodel.LACPModeStatic) != lacp {
		return fmt.Errorf("%s reads mode %q, which is not the state's (changed outside Terraform?)", name, mode)
	}
	return nil
}

// resetLACP is step 1: an LACP member's short timeout and port priority
// set back to their defaults, in one commit, only where data shows them
// otherwise. It returns what it reset, for messages, and false if the
// destroy must stop (the error is in diags; nothing has changed).
func (r *memberResource) resetLACP(ctx context.Context, name string, number int, data *fsmodel.Data, diags *diag.Diagnostics) ([]string, bool) {
	group := normalize.AggregatePortName(number)
	off, dflt := false, uint32(fsmodel.DefaultLACPSystemPriority)
	me := fsmodel.MemberEdit{Name: name}
	var reset, ocLeaves []string
	if i, ok := data.Interface(name); ok && i.LACP != nil && i.LACP.ShortTimeout != nil && *i.LACP.ShortTimeout {
		me.ShortTimeout = &off
		reset = append(reset, "short timeout (off)")
	}
	if li, ok := data.LACPInterface(name); ok && li.SystemPriority != nil && *li.SystemPriority != dflt {
		me.PortPriority = &dflt
		reset = append(reset, fmt.Sprintf("port priority (%d)", dflt))
		ocLeaves = append(ocLeaves, fmt.Sprintf("lacp/interfaces/interface[name=%s]/config/system-priority (port_priority)", name))
	}
	if len(reset) == 0 {
		return nil, true
	}
	edit, err := fsmodel.EditAggregateMember(me)
	if err != nil {
		diags.AddError("Invalid change", err.Error())
		return nil, false
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_aggregate_port_member %s: reset its LACP settings before it leaves %s", name, group),
		Filter:  memberFilter(name, 0, true),
		Precondition: func(before *fsmodel.Data) error {
			if err := stillMemberOf(before, name, number, true); err != nil {
				return err
			}
			// The group the port is in changes too: it may be protected.
			return r.pd.policy.CheckAggregatePort(number)
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			if err := stillMemberOf(after, name, number, true); err != nil {
				return fmt.Errorf("after the reset: %w", err)
			}
			if i, ok := after.Interface(name); ok && i.LACP != nil && i.LACP.ShortTimeout != nil && *i.LACP.ShortTimeout {
				return fmt.Errorf("%s short-timeout still reads true", name)
			}
			if li, ok := after.LACPInterface(name); ok && li.SystemPriority != nil && *li.SystemPriority != dflt {
				return fmt.Errorf("the OpenConfig leaf lacp/interfaces/interface[name=%s]/config/system-priority (port_priority) reads back as %d, want %d",
					name, *li.SystemPriority, dflt)
			}
			return nil
		},
	})
	if errors.Is(err, errMemberGone) {
		diags.AddWarning("Port already out of its aggregate port", fmt.Sprintf("%s was in no aggregate port; nothing was changed.", name))
		return nil, false
	}
	if err != nil {
		addNetconfError(diags, fmt.Sprintf("Could not reset the LACP settings of %s before taking it out of %s", name, group),
			withNote(explainOpenConfigLACP(err, ocLeaves), fmt.Sprintf("Nothing else was written: %s has not left %s.", name, group)))
		return nil, false
	}
	addWarnings(diags, "fsnetconf_aggregate_port_member", res.Warnings)
	return reset, true
}

// leave is step 2: the member entry deleted by its name alone, nothing else
// in the edit. Its read covers the port's enable, so that Before and After
// show the admin state; the switch shuts the port down as it leaves, which
// Verify accepts.
func (r *memberResource) leave(ctx context.Context, name string, number int) (*netconf.Result, error) {
	edit, err := fsmodel.EditAggregateMemberLeave(name)
	if err != nil {
		return nil, err
	}
	return r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_aggregate_port_member %s: leave %s", name, normalize.AggregatePortName(number)),
		Filter:  enableFilter(name),
		Precondition: func(before *fsmodel.Data) error {
			m, ok := before.AggregateMember(name)
			if !ok {
				return errMemberGone
			}
			if m.APNumber == nil || int(*m.APNumber) != number {
				return fmt.Errorf("%s is in aggregate port %s, not %s as the state says (changed outside Terraform?); run terraform plan again",
					name, uint32String(m.APNumber), normalize.AggregatePortName(number))
			}
			// The group the port leaves changes too: it may be protected.
			return r.pd.policy.CheckAggregatePort(number)
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			if m, ok := after.AggregateMember(name); ok {
				return fmt.Errorf("%s is still a member (of aggregate port %s) after the delete", name, uint32String(m.APNumber))
			}
			return nil
		},
	})
}

// bringUp is step 3: <enable>true</enable> on a port that is in no group
// and reads down, and nothing else. errAlreadyUp: it reads up already, and
// nothing was written.
func (r *memberResource) bringUp(ctx context.Context, name string) (*netconf.Result, error) {
	on := true
	edit, err := fsmodel.EditInterface(fsmodel.InterfaceEdit{Name: name, Enable: &on})
	if err != nil {
		return nil, err
	}
	return r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_aggregate_port_member %s: up again after leaving its group", name),
		Filter:  enableFilter(name),
		Precondition: func(before *fsmodel.Data) error {
			if m, ok := before.AggregateMember(name); ok {
				return fmt.Errorf("%s is in aggregate port %s again (changed outside Terraform?); nothing was written", name, uint32String(m.APNumber))
			}
			i, _ := before.Interface(name)
			switch e := enableOf(i); {
			case e == nil:
				return fmt.Errorf("the switch returned no enable for %s; nothing was written", name)
			case *e:
				return errAlreadyUp
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			i, _ := after.Interface(name)
			if e := enableOf(i); e == nil || !*e {
				return fmt.Errorf("%s enable reads back as %s, want true", name, boolString(e))
			}
			return nil
		},
	})
}

// enableOf is an interface's enable, nil when the interface or the leaf is
// absent (fsnetconf_interface reads that as null, neither up nor down).
func enableOf(i *fsmodel.Interface) *bool {
	if i == nil {
		return nil
	}
	return i.Enable
}

// withNote appends note to the message of a netconf error (or of any other
// error), for what the operator must know beyond the transaction that
// failed.
func withNote(err error, note string) error {
	var e *netconf.Error
	if !errors.As(err, &e) {
		return fmt.Errorf("%w\n\n%s", err, note)
	}
	c := *e
	c.Msg += "\n\n" + note
	return &c
}

// ImportState takes the port name: terraform import
// fsnetconf_aggregate_port_member.x TF0/5. Read fills in the rest.
func (r *memberResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if r.pd != nil {
		if err := r.pd.policy.CheckAggregateMember(req.ID); err != nil {
			resp.Diagnostics.AddError(refusalTitle(err, "Port"), err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("on_destroy"), onDestroyRemove)...)
}

// memberFilter reads a member's entry and lacp augment, its group's entry
// when group is not 0, and with lacp its OpenConfig port priority.
func memberFilter(name string, group int, lacp bool) string {
	f := fsmodel.AggregateFilter{Members: []string{name}}
	if group != 0 {
		f.Groups = []string{normalize.AggregatePortName(group)}
	}
	filter := fsmodel.FilterAggregatePorts(f) + fsmodel.FilterInterfaceLACP(name)
	if lacp {
		filter += fsmodel.FilterLACP(false, name)
	}
	return filter
}

// write runs one transaction: create = true makes the port a member (its
// group must exist, and it must not be in another group); otherwise the
// port must already be in set.group's group.
func (r *memberResource) write(ctx context.Context, name, what string, set memberSettings, create bool, diags *diag.Diagnostics) (*fsmodel.Data, bool) {
	group := set.group
	// Checked at plan time already; again here, with the same policy.
	for _, err := range []error{r.pd.policy.CheckAggregateMember(name), r.pd.policy.CheckAggregatePort(group)} {
		if err != nil {
			diags.AddError(refusalTitle(err, "Port"), err.Error())
			return nil, false
		}
	}
	lacp := set.mode != fsmodel.LACPModeStatic
	if !lacp && (set.shortTimeout != nil || set.portPriority != nil) {
		diags.AddError("Invalid change", fmt.Sprintf("%s is a static member: it has no short timeout or port priority.", name))
		return nil, false
	}
	me := fsmodel.MemberEdit{Name: name, ShortTimeout: set.shortTimeout, PortPriority: set.portPriority}
	if set.entry {
		me.AggregatePort, me.Mode = group, set.mode
	}
	edit, err := fsmodel.EditAggregateMember(me)
	if err != nil {
		diags.AddError("Invalid change", err.Error())
		return nil, false
	}
	agName := normalize.AggregatePortName(group)
	var ocLeaves []string
	if set.portPriority != nil {
		ocLeaves = append(ocLeaves, fmt.Sprintf("lacp/interfaces/interface[name=%s]/config/system-priority (port_priority)", name))
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_aggregate_port_member %s: %s %s", name, what, agName),
		Filter:  memberFilter(name, group, lacp),
		Precondition: func(before *fsmodel.Data) error {
			if _, ok := before.AggregatePort(agName); !ok {
				return fmt.Errorf("%s does not exist, so %s cannot join it. Create it first (fsnetconf_aggregate_port), and set aggregate_port "+
					"from its number attribute so that Terraform orders the two", agName, name)
			}
			m, ok := before.AggregateMember(name)
			switch {
			case ok && m.APNumber != nil && int(*m.APNumber) != group:
				return fmt.Errorf("%s is already a member of %s; take it out of that group first", name, normalize.AggregatePortName(int(*m.APNumber)))
			case !ok && !create:
				return fmt.Errorf("%s is no longer a member of %s (changed outside Terraform?); run terraform plan again", name, agName)
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			m, ok := after.AggregateMember(name)
			if !ok || m.APNumber == nil || int(*m.APNumber) != group {
				return fmt.Errorf("%s is not a member of %s after the write", name, agName)
			}
			if mode, _ := m.Mode(); mode != set.mode {
				return fmt.Errorf("%s reads back mode %q, want %q", name, mode, set.mode)
			}
			if set.shortTimeout != nil {
				i, ok := after.Interface(name)
				if !ok || i.LACP == nil || i.LACP.ShortTimeout == nil || *i.LACP.ShortTimeout != *set.shortTimeout {
					return fmt.Errorf("%s short-timeout does not read back as %v", name, *set.shortTimeout)
				}
			}
			if set.portPriority != nil {
				li, ok := after.LACPInterface(name)
				if !ok || li.SystemPriority == nil || *li.SystemPriority != *set.portPriority {
					got := "absent"
					if ok && li.SystemPriority != nil {
						got = fmt.Sprint(*li.SystemPriority)
					}
					return fmt.Errorf("the OpenConfig leaf lacp/interfaces/interface[name=%s]/config/system-priority (port_priority) reads back as %s, want %d",
						name, got, *set.portPriority)
				}
			}
			return nil
		},
	})
	if err != nil {
		addNetconfError(diags, fmt.Sprintf("Could not %s %s for %s", what, agName, name), explainOpenConfigLACP(err, ocLeaves))
		return nil, false
	}
	addWarnings(diags, "fsnetconf_aggregate_port_member", res.Warnings)
	return res.After, true
}

// memberState is the resource's state for name as read in data.
func memberState(name string, data *fsmodel.Data, policy types.String) *memberModel {
	m := &memberModel{
		Name:         types.StringValue(name),
		ShortTimeout: types.BoolNull(),
		PortPriority: types.Int64Null(),
		OnDestroy:    types.StringValue(onDestroy(policy)),
	}
	if e, ok := data.AggregateMember(name); ok {
		m.AggregatePort = uint32PtrValue(e.APNumber)
		mode, _ := e.Mode()
		m.Mode = types.StringValue(mode)
	}
	if m.Mode.ValueString() == fsmodel.LACPModeStatic {
		return m
	}
	if i, ok := data.Interface(name); ok && i.LACP != nil {
		m.ShortTimeout = boolPtrValue(i.LACP.ShortTimeout)
	}
	if li, ok := data.LACPInterface(name); ok {
		m.PortPriority = uint32PtrValue(li.SystemPriority)
	}
	return m
}

// explainOpenConfigLACP adds, to a refusal by the switch of a change that
// wrote OpenConfig LACP leaves, which leaves those were and what to do.
func explainOpenConfigLACP(err error, leaves []string) error {
	var e *netconf.Error
	if len(leaves) == 0 || !errors.As(err, &e) || e.Kind != netconf.KindRPC {
		return err
	}
	c := *e
	c.Msg += "\n\nThis change wrote the OpenConfig leaf " + strings.Join(leaves, " and ") + ". This switch has accepted OpenConfig " +
		"LACP writes over NETCONF, but a firmware may refuse them: if the refusal above is about it, nothing was changed. " +
		"Leave the attribute out of the configuration and set it on the CLI instead (lacp port-priority, lacp system-priority), and " +
		"raise the refusal with FS."
	return &c
}

// memberNameValidator checks a member port at validation time: a TF or Hu
// port (ModifyPlan checks the provider block's protections).
type memberNameValidator struct{}

func (v memberNameValidator) Description(context.Context) string {
	return "a port, TF0/1-TF0/48 or Hu0/49-Hu0/56"
}

func (v memberNameValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v memberNameValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	name := req.ConfigValue.ValueString()
	if !normalize.IsPhysicalPortName(name) {
		detail := fmt.Sprintf("%q is not a port that can join an aggregate port: TF0/1-TF0/48 or Hu0/49-Hu0/56, as NETCONF names them.", name)
		if hint, ok := normalize.ShortNameHint(name); ok {
			detail += fmt.Sprintf(" Use %q.", hint)
		}
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid port name", detail)
		return
	}
	if err := planPolicy.CheckAggregateMember(name); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, refusalTitle(err, "Port"), err.Error())
	}
}
