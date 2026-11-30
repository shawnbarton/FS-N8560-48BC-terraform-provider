package provider

import (
	"context"
	"fmt"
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
)

var (
	_ resource.ResourceWithConfigure   = &lacpResource{}
	_ resource.ResourceWithImportState = &lacpResource{}
	_ resource.ResourceWithModifyPlan  = &lacpResource{}
)

// lacpID is the id of the one fsnetconf_lacp a switch has.
const lacpID = "lacp"

// newLACPResource is resource "fsnetconf_lacp": the switch-wide link
// aggregation settings, one per switch. system_priority is OpenConfig's
// lacp/config/system-priority (the FS models do not have it); load_balance
// is FS aggregateports' global method, which every group without one of its
// own follows.
//
// Destroy writes back the defaults: system priority 32768, and no global
// method (the switch's "enhanced profile").
func newLACPResource() resource.Resource { return &lacpResource{} }

type lacpResource struct {
	pd *providerData
}

type lacpModel struct {
	ID             types.String `tfsdk:"id"`
	SystemPriority types.Int64  `tfsdk:"system_priority"`
	LoadBalance    types.String `tfsdk:"load_balance"`
}

func (r *lacpResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_lacp"
}

func (r *lacpResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "The switch-wide link aggregation settings; at most one per switch. They apply to every aggregate port. " +
			"Destroying the resource returns them to the switch's defaults (system priority 32768, load balancing `enhanced profile`).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Always `lacp`; also the import ID.",
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"system_priority": schema.Int64Attribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: fmt.Sprintf("LACP system priority, 0-%d (`lacp system-priority`; %d by default): the lower one of the two "+
					"ends of a link decides which ports aggregate. Written through OpenConfig (`lacp/config/system-priority`). "+
					"If not set it reads the switch's value; removing it from the configuration leaves the "+
					"switch as it is.", fsmodel.MaxLACPPriority, fsmodel.DefaultLACPSystemPriority),
				Validators:    []validator.Int64{int64Between(0, fsmodel.MaxLACPPriority)},
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()},
			},
			"load_balance": schema.StringAttribute{
				Optional: true,
				Computed: true,
				MarkdownDescription: "The switch-wide load balancing, which every aggregate port without a method of its own follows: " +
					strings.Join(quoteAll(fsmodel.LoadBalanceMethods()), ", ") + ". If not set it reads the switch's value (`" +
					fsmodel.DefaultLoadBalance + "` by default); removing it from the configuration leaves the switch as it is.",
				Validators:    []validator.String{stringOneOf(fsmodel.LoadBalanceMethods()...)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
	}
}

func (r *lacpResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

// ModifyPlan fills in the id and says what a destroy does.
func (r *lacpResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		resp.Diagnostics.AddWarning("Destroying returns the switch-wide LACP settings to the switch's defaults",
			fmt.Sprintf("The system priority is written back to %d and the switch-wide load balancing is removed (the switch's default is %q), "+
				"which every aggregate port without a method of its own follows.", fsmodel.DefaultLACPSystemPriority, fsmodel.DefaultLoadBalance))
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("id"), lacpID)...)
}

// lacpSettings are what one write sets; a nil field is left alone.
// LoadBalance "" removes the global method.
type lacpSettings struct {
	SystemPriority *uint32
	LoadBalance    *string
}

func (s lacpSettings) empty() bool { return s.SystemPriority == nil && s.LoadBalance == nil }

func (r *lacpResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var cfg lacpModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	set := configuredLACP(cfg)
	if set.empty() {
		r.readInto(ctx, &resp.State, &resp.Diagnostics)
		return
	}
	data, ok := r.write(ctx, "set", set, &resp.Diagnostics)
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, lacpState(data))...)
}

func (r *lacpResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	r.readInto(ctx, &resp.State, &resp.Diagnostics)
}

func (r *lacpResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var cfg, state lacpModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	set := configuredLACP(cfg)
	if set.SystemPriority != nil && !state.SystemPriority.IsNull() && state.SystemPriority.ValueInt64() == int64(*set.SystemPriority) {
		set.SystemPriority = nil
	}
	if set.LoadBalance != nil && state.LoadBalance.ValueString() == *set.LoadBalance {
		set.LoadBalance = nil
	}
	if set.empty() {
		r.readInto(ctx, &resp.State, &resp.Diagnostics)
		return
	}
	data, ok := r.write(ctx, "change", set, &resp.Diagnostics)
	if !ok {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, lacpState(data))...)
}

// Delete writes back the defaults, where the state shows something else.
func (r *lacpResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	if !requireConfigured(r.pd, &resp.Diagnostics) {
		return
	}
	var state lacpModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var set lacpSettings
	if state.SystemPriority.IsNull() || state.SystemPriority.ValueInt64() != fsmodel.DefaultLACPSystemPriority {
		v := uint32(fsmodel.DefaultLACPSystemPriority)
		set.SystemPriority = &v
	}
	if state.LoadBalance.ValueString() != fsmodel.DefaultLoadBalance {
		none := ""
		set.LoadBalance = &none
	}
	if set.empty() {
		return
	}
	r.write(ctx, "return to the defaults", set, &resp.Diagnostics)
}

// ImportState takes "lacp": terraform import fsnetconf_lacp.x lacp.
func (r *lacpResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != lacpID {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("The switch-wide LACP settings are imported with the ID %q, not %q.", lacpID, req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), lacpID)...)
}

// configuredLACP returns what the configuration sets.
func configuredLACP(cfg lacpModel) lacpSettings {
	var s lacpSettings
	if !cfg.SystemPriority.IsNull() && !cfg.SystemPriority.IsUnknown() {
		v := uint32(cfg.SystemPriority.ValueInt64())
		s.SystemPriority = &v
	}
	if !cfg.LoadBalance.IsNull() && !cfg.LoadBalance.IsUnknown() {
		v := cfg.LoadBalance.ValueString()
		s.LoadBalance = &v
	}
	return s
}

// lacpFilter reads the two settings.
func lacpFilter() string {
	return fsmodel.FilterAggregatePorts(fsmodel.AggregateFilter{LoadBalance: true}) + fsmodel.FilterLACP(true)
}

// readInto reads the settings into state.
func (r *lacpResource) readInto(ctx context.Context, state *tfsdk.State, diags *diag.Diagnostics) {
	data, err := r.pd.read(ctx, "fsnetconf_lacp", false, lacpFilter(), diags)
	if err != nil {
		addNetconfError(diags, "Could not read the switch-wide LACP settings", err)
		return
	}
	diags.Append(state.Set(ctx, lacpState(data))...)
}

// write runs one transaction setting set.
func (r *lacpResource) write(ctx context.Context, what string, set lacpSettings, diags *diag.Diagnostics) (*fsmodel.Data, bool) {
	edit, err := fsmodel.EditLACPGlobal(fsmodel.LACPGlobalEdit{SystemPriority: set.SystemPriority, LoadBalance: set.LoadBalance})
	if err != nil {
		diags.AddError("Invalid change", err.Error())
		return nil, false
	}
	var ocLeaves []string
	if set.SystemPriority != nil {
		ocLeaves = append(ocLeaves, "lacp/config/system-priority (system_priority)")
	}
	res, err := r.pd.client.Write(ctx, netconf.Change{
		Summary: "fsnetconf_lacp: " + what,
		// The groups' names too, so that leftover candidate changes to them
		// are seen before the write.
		Filter: fsmodel.FilterAggregatePorts(fsmodel.AggregateFilter{GroupNames: true, LoadBalance: true}) + fsmodel.FilterLACP(true),
		Edit:   edit,
		Verify: func(after *fsmodel.Data) error {
			if p := set.SystemPriority; p != nil && (after.LACPSystemPriority == nil || *after.LACPSystemPriority != *p) {
				return fmt.Errorf("the OpenConfig leaf lacp/config/system-priority (system_priority) reads back as %s, want %d", uint32String(after.LACPSystemPriority), *p)
			}
			if lb := set.LoadBalance; lb != nil {
				want := *lb
				if want == "" {
					want = fsmodel.DefaultLoadBalance
				}
				if derefString(after.AggregateLoadBalance) != want {
					return fmt.Errorf("the switch-wide load-balance reads back as %q, want %q", derefString(after.AggregateLoadBalance), want)
				}
			}
			return nil
		},
	})
	if err != nil {
		addNetconfError(diags, "Could not "+what+" the switch-wide LACP settings", explainOpenConfigLACP(err, ocLeaves))
		return nil, false
	}
	addWarnings(diags, "fsnetconf_lacp", res.Warnings)
	return res.After, true
}

// lacpState is the resource's state as read in data.
func lacpState(data *fsmodel.Data) *lacpModel {
	m := &lacpModel{ID: types.StringValue(lacpID), SystemPriority: uint32PtrValue(data.LACPSystemPriority), LoadBalance: types.StringNull()}
	if data.AggregateLoadBalance != nil {
		m.LoadBalance = types.StringValue(*data.AggregateLoadBalance)
	}
	return m
}
