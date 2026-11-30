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
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

var (
	_ resource.ResourceWithConfigure   = &aggregatePortResource{}
	_ resource.ResourceWithImportState = &aggregatePortResource{}
	_ resource.ResourceWithModifyPlan  = &aggregatePortResource{}
)

// newAggregatePortResource is resource "fsnetconf_aggregate_port": one
// aggregate port (a link aggregation group), the interface Ag<number>.
// It writes FS aggregateports' entry for the group: load
// balancing, minimum links and the minimum-links action. The group's own
// interface settings (description, shutdown, MTU, VLANs) use
// fsnetconf_interface and fsnetconf_interface_switchport with the name
// Ag<number>; its member ports, fsnetconf_aggregate_port_member.
//
// Create refuses a group that already exists (import it instead), and the
// read-back must show the group and its interface Ag<number>, or the
// commit is undone. Delete is refused while a port is still in the group.
func newAggregatePortResource() resource.Resource { return &aggregatePortResource{} }

type aggregatePortResource struct {
	pd *providerData
}

type aggregatePortModel struct {
	Number         types.Int64  `tfsdk:"number"`
	Name           types.String `tfsdk:"name"`
	LoadBalance    types.String `tfsdk:"load_balance"`
	MinLinks       types.Int64  `tfsdk:"min_links"`
	MinLinksAction types.String `tfsdk:"min_links_action"`
	MaxMembers     types.Int64  `tfsdk:"max_members"`
}

// errGroupGone marks a delete whose group is already gone.
var errGroupGone = errors.New("the aggregate port is not on the switch")

// errAggregateInterfaceGone marks a write to an aggregate port's interface
// (Ag<N>) that is not on the switch: its group was deleted, outside
// Terraform for instance. The interface exists only while its group does;
// a physical port cannot vanish, so for one the absence stays an error.
var errAggregateInterfaceGone = errors.New("the aggregate port is not on the switch")

// interfaceMissing is the error for name being absent from a read before a
// write: errAggregateInterfaceGone for an aggregate port's interface,
// otherwise what the caller says.
func interfaceMissing(name string, otherwise error) error {
	if normalize.IsAggregatePortName(name) {
		return fmt.Errorf("%s: %w", name, errAggregateInterfaceGone)
	}
	return otherwise
}

// dropGoneAggregateInterface handles drift on a resource that manages
// settings of an aggregate port's interface (Ag<N>) when the refresh finds
// no such interface: its group was deleted, outside Terraform. As for a
// VLAN or a group that is gone, the resource leaves the state, with the
// same warning as fsnetconf_aggregate_port's, and the plan sets the
// settings again (after the group, which its own resource creates again).
func dropGoneAggregateInterface(ctx context.Context, name, settings string, resp *resource.ReadResponse) {
	resp.Diagnostics.AddWarning("Aggregate port gone", fmt.Sprintf("%s is not on the switch (deleted outside Terraform?), nor %s with it. "+
		"The plan sets them again, once %s exists again (its fsnetconf_aggregate_port creates it).", name, settings, name))
	resp.State.RemoveResource(ctx)
}

// warnAggregateInterfaceGone is a destroy's answer to errAggregateInterfaceGone,
// worded like fsnetconf_aggregate_port's own.
func warnAggregateInterfaceGone(name string, diags *diag.Diagnostics) {
	diags.AddWarning("Aggregate port already gone", fmt.Sprintf("%s was not on the switch; nothing was changed.", name))
}

func (r *aggregatePortResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aggregate_port"
}

func (r *aggregatePortResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	numbers := "`1`-`255`"
	resp.Schema = schema.Schema{
		MarkdownDescription: "One aggregate port (a link aggregation group, LACP or static), the interface `Ag<number>`. " +
			"Its description, shutdown, MTU and VLANs are set with `fsnetconf_interface` and `fsnetconf_interface_switchport` " +
			"on `Ag<number>`, its ports with `fsnetconf_aggregate_port_member`. A new group starts as an access port in VLAN 1. " +
			"Destroying the resource deletes the group, and is refused while a port is still in it.",
		Attributes: map[string]schema.Attribute{
			"number": schema.Int64Attribute{
				Required:            true,
				MarkdownDescription: "The group's number, " + numbers + ". Changing it replaces the resource.",
				Validators:          []validator.Int64{aggregateNumberValidator{}},
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.RequiresReplace()},
			},
			"name": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The group's interface name, `Ag<number>`, for `fsnetconf_interface` and `fsnetconf_interface_switchport`.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"load_balance": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "Load balancing: one of " + strings.Join(quoteAll(fsmodel.LoadBalanceMethods()), ", ") + ". " +
					"If not set, the group follows the switch-wide method (`fsnetconf_lacp`), and this reads that method " +
					"(`enhanced profile` by default); removing it from the configuration leaves the switch as it is.",
				Validators:    []validator.String{stringOneOf(fsmodel.LoadBalanceMethods()...)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"min_links": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: fmt.Sprintf("The least number of member ports that must be up for the group to be up, %d-%d. "+
					"If not set it reads %d; removing it from the configuration leaves the switch as it is.", fsmodel.MinLinksMin, fsmodel.MinLinksMax, fsmodel.DefaultMinLinks),
				Validators:    []validator.Int64{int64Between(fsmodel.MinLinksMin, fsmodel.MinLinksMax)},
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"min_links_action": schema.StringAttribute{
				Optional: true,
				MarkdownDescription: "`shutdown`: shut the group down while fewer than `min_links` members are up. **Caution:** on this " +
					"switch the action can leave a member port shut down after its group is gone: check the " +
					"ports' admin state after removing a group that had it. Not set: no action.",
				Validators: []validator.String{stringOneOf(fsmodel.MinLinksActionShutdown)},
			},
			"max_members": schema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "The most ports the group takes (16), as the switch reports it.",
				PlanModifiers:       []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *aggregatePortResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan checks the group with the provider block's policy, fills in
// its name, and says what a destroy does.
func (r *aggregatePortResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() { // destroy
		var st aggregatePortModel
		if resp.Diagnostics.Append(req.State.Get(ctx, &st)...); resp.Diagnostics.HasError() {
			return
		}
		if r.pd != nil {
			if err := r.pd.policy.CheckAggregatePort(int(st.Number.ValueInt64())); err != nil {
				refuseDestroyIfNotAllowed(r.pd, err, "Aggregate port", &resp.Diagnostics)
				return
			}
		}
		name := normalize.AggregatePortName(int(st.Number.ValueInt64()))
		resp.Diagnostics.AddWarning("Destroying deletes the aggregate port "+name,
			fmt.Sprintf("The group %s and its interface (its description and VLAN settings with it) are deleted. The apply refuses this, "+
				"changing nothing, while a port is still in the group: remove its fsnetconf_aggregate_port_member resources in the same "+
				"apply (they depend on this resource, so Terraform removes them first) or before.", name))
		return
	}
	var plan aggregatePortModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() || plan.Number.IsUnknown() {
		return
	}
	n := int(plan.Number.ValueInt64())
	if r.pd != nil {
		if err := r.pd.policy.CheckAggregatePort(n); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("number"), refusalTitle(err, "Aggregate port"), err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("name"), normalize.AggregatePortName(n))...)
}

// groupSettings are the settings one write changes; a nil field is left
// alone. MinLinksAction "" removes the action.
type groupSettings struct {
	LoadBalance    *string
	MinLinks       *uint32
	MinLinksAction *string
}

func (s groupSettings) empty() bool {
	return s.LoadBalance == nil && s.MinLinks == nil && s.MinLinksAction == nil
}

// configuredGroup returns what the configuration sets (not the plan).
func configuredGroup(ctx context.Context, cfg tfsdk.Config, diags *diag.Diagnostics) groupSettings {
	var m aggregatePortModel
	var s groupSettings
	diags.Append(cfg.Get(ctx, &m)...)
	if !m.LoadBalance.IsNull() && !m.LoadBalance.IsUnknown() {
		v := m.LoadBalance.ValueString()
		s.LoadBalance = &v
	}
	if !m.MinLinks.IsNull() && !m.MinLinks.IsUnknown() {
		v := uint32(m.MinLinks.ValueInt64())
		s.MinLinks = &v
	}
	if !m.MinLinksAction.IsNull() && !m.MinLinksAction.IsUnknown() {
		v := m.MinLinksAction.ValueString()
		s.MinLinksAction = &v
	}
	return s
}

func (r *aggregatePortResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan aggregatePortModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	set := configuredGroup(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	n := int(plan.Number.ValueInt64())
	after, ok := r.write(ctx, n, "create", set, true, &resp.Diagnostics)
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, groupState(n, after))...)
}

func (r *aggregatePortResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state aggregatePortModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	n := int(state.Number.ValueInt64())
	name := normalize.AggregatePortName(n)
	data, err := r.pd.read(ctx, "fsnetconf_aggregate_port", false, fsmodel.FilterAggregatePorts(fsmodel.AggregateFilter{Groups: []string{name}}), &resp.Diagnostics)
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not read the aggregate port "+name, err)
		return
	}
	g, ok := data.AggregatePort(name)
	if !ok {
		resp.Diagnostics.AddWarning("Aggregate port gone", fmt.Sprintf("%s is not on the switch (deleted outside Terraform?). The plan creates it again.", name))
		resp.State.RemoveResource(ctx)
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, groupState(n, g))...)
}

func (r *aggregatePortResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var plan, state aggregatePortModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	set := configuredGroup(ctx, req.Config, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	// Write only what is configured and differs from state; an action no
	// longer configured is removed.
	if set.LoadBalance != nil && state.LoadBalance.ValueString() == *set.LoadBalance {
		set.LoadBalance = nil
	}
	if set.MinLinks != nil && !state.MinLinks.IsNull() && state.MinLinks.ValueInt64() == int64(*set.MinLinks) {
		set.MinLinks = nil
	}
	switch hadAction := !state.MinLinksAction.IsNull(); {
	case set.MinLinksAction != nil && hadAction:
		set.MinLinksAction = nil
	case set.MinLinksAction == nil && hadAction:
		none := ""
		set.MinLinksAction = &none
	}
	n := int(plan.Number.ValueInt64())
	if set.empty() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
		return
	}
	after, ok := r.write(ctx, n, "update", set, false, &resp.Diagnostics)
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, groupState(n, after))...)
}

// Delete deletes the group's entry, unless a port is still in the group.
// The read-back must show the group and its interface gone.
func (r *aggregatePortResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state aggregatePortModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	n := int(state.Number.ValueInt64())
	name := normalize.AggregatePortName(n)
	if err := r.pd.policy.CheckAggregatePort(n); err != nil {
		resp.Diagnostics.AddError(refusalTitle(err, "Aggregate port"), err.Error())
		return
	}
	edit, err := fsmodel.EditAggregatePortDelete(n)
	if err != nil {
		resp.Diagnostics.AddError("Invalid change", err.Error())
		return
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_aggregate_port %s: delete", name),
		// The group, every member's group, and the group's interface.
		Filter: fsmodel.FilterAggregatePorts(fsmodel.AggregateFilter{Groups: []string{name}, MemberGroups: true}) + fsmodel.FilterInterfaceBasics(name),
		Precondition: func(before *fsmodel.Data) error {
			g, ok := before.AggregatePort(name)
			if !ok {
				return errGroupGone
			}
			members := before.MembersOf(n)
			if len(members) > 0 || (g.MemberCount != nil && *g.MemberCount > 0) {
				list := strings.Join(members, ", ")
				if list == "" {
					list = fmt.Sprintf("%d, as the switch counts them", *g.MemberCount)
				}
				return fmt.Errorf("%s still has member ports (%s), so it is not deleted. Remove them first: their fsnetconf_aggregate_port_member "+
					"resources, or on the CLI", name, list)
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			if _, ok := after.AggregatePort(name); ok {
				return fmt.Errorf("%s is still there after the delete", name)
			}
			if _, ok := after.Interface(name); ok {
				return fmt.Errorf("the group's entry is gone, but the interface %s is still there", name)
			}
			return nil
		},
	})
	if errors.Is(err, errGroupGone) {
		resp.Diagnostics.AddWarning("Aggregate port already gone", fmt.Sprintf("%s was not on the switch; nothing was changed.", name))
		return
	}
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not delete the aggregate port "+name, err)
		return
	}
	addWarnings(&resp.Diagnostics, "fsnetconf_aggregate_port", res.Warnings)
}

// ImportState takes the group's number or name: terraform import
// fsnetconf_aggregate_port.x 1 (or Ag1). Read fills in the rest.
func (r *aggregatePortResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	n, ok := normalize.AggregatePortNumber(req.ID)
	if !ok {
		v, err := strconv.Atoi(req.ID)
		if err != nil || v < normalize.MinAggregatePort || v > normalize.MaxAggregatePort || strconv.Itoa(v) != req.ID {
			resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("Expected an aggregate port number such as 1 (or Ag1), got %q.", req.ID))
			return
		}
		n = v
	}
	if r.pd != nil {
		if err := r.pd.policy.CheckAggregatePort(n); err != nil {
			resp.Diagnostics.AddError(refusalTitle(err, "Aggregate port"), err.Error())
			return
		}
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("number"), int64(n))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), normalize.AggregatePortName(n))...)
}

// write creates (create = true: the group must not exist yet) or changes
// group n in one transaction, and returns the group as read back.
func (r *aggregatePortResource) write(ctx context.Context, n int, what string, set groupSettings, create bool, diags *diag.Diagnostics) (*fsmodel.AggregatePort, bool) {
	name := normalize.AggregatePortName(n)
	// Checked at plan time already; again here, so that nothing reaches
	// the switch on a stale plan (the wire guard checks the XML a third
	// time).
	if err := r.pd.policy.CheckAggregatePort(n); err != nil {
		diags.AddError(refusalTitle(err, "Aggregate port"), err.Error())
		return nil, false
	}
	edit, err := fsmodel.EditAggregatePort(fsmodel.AggregatePortEdit{Number: n, LoadBalance: set.LoadBalance, MinLinks: set.MinLinks, MinLinksAction: set.MinLinksAction})
	if err != nil {
		diags.AddError("Invalid change", err.Error())
		return nil, false
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: fmt.Sprintf("fsnetconf_aggregate_port %s: %s", name, what),
		Filter:  fsmodel.FilterAggregatePorts(fsmodel.AggregateFilter{Groups: []string{name}}) + fsmodel.FilterInterfaceBasics(name),
		Precondition: func(before *fsmodel.Data) error {
			_, exists := before.AggregatePort(name)
			switch {
			case create && exists:
				return fmt.Errorf("%s already exists on the switch, so it is not created again. To manage it, import it: "+
					"terraform import <resource address> %d (or an import block with id = \"%d\")", name, n, n)
			case !create && !exists:
				return fmt.Errorf("%s is not on the switch (deleted outside Terraform?); run terraform plan again", name)
			}
			return nil
		},
		Edit: edit,
		Verify: func(after *fsmodel.Data) error {
			g, ok := after.AggregatePort(name)
			if !ok {
				return fmt.Errorf("%s is not on the switch after the write", name)
			}
			if _, ok := after.Interface(name); !ok {
				return fmt.Errorf("the group's entry %s is there, but not its interface %s: the switch did not make the aggregate port an interface", name, name)
			}
			if set.LoadBalance != nil && derefString(g.LoadBalance) != *set.LoadBalance {
				return fmt.Errorf("%s load-balance reads back as %q, want %q", name, derefString(g.LoadBalance), *set.LoadBalance)
			}
			if set.MinLinks != nil && (g.MinLinks == nil || *g.MinLinks != *set.MinLinks) {
				return fmt.Errorf("%s min-links reads back as %s, want %d", name, uint32String(g.MinLinks), *set.MinLinks)
			}
			if set.MinLinksAction != nil && derefString(g.MinLinksAction) != *set.MinLinksAction {
				return fmt.Errorf("%s min-links-action reads back as %q, want %q", name, derefString(g.MinLinksAction), *set.MinLinksAction)
			}
			return nil
		},
	})
	if err != nil {
		addNetconfError(diags, fmt.Sprintf("Could not %s the aggregate port %s", what, name), err)
		return nil, false
	}
	addWarnings(diags, "fsnetconf_aggregate_port", res.Warnings)
	g, _ := res.After.AggregatePort(name)
	return g, true
}

// groupState is the resource's state for group n as read.
func groupState(n int, g *fsmodel.AggregatePort) *aggregatePortModel {
	m := &aggregatePortModel{
		Number:         types.Int64Value(int64(n)),
		Name:           types.StringValue(normalize.AggregatePortName(n)),
		LoadBalance:    types.StringNull(),
		MinLinks:       uint32PtrValue(g.MinLinks),
		MinLinksAction: types.StringNull(),
		MaxMembers:     uint32PtrValue(g.MaxMembers),
	}
	if g.LoadBalance != nil {
		m.LoadBalance = types.StringValue(*g.LoadBalance)
	}
	if g.MinLinksAction != nil {
		m.MinLinksAction = types.StringValue(*g.MinLinksAction)
	}
	return m
}

// aggregateNumberValidator checks a group number against planPolicy at
// validation time (ModifyPlan checks the provider block's protections).
type aggregateNumberValidator struct{}

func (v aggregateNumberValidator) Description(context.Context) string {
	return "an aggregate port number, 1-255"
}

func (v aggregateNumberValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v aggregateNumberValidator) ValidateInt64(_ context.Context, req validator.Int64Request, resp *validator.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := planPolicy.CheckAggregatePort(int(req.ConfigValue.ValueInt64())); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, refusalTitle(err, "Aggregate port"), err.Error())
	}
}
