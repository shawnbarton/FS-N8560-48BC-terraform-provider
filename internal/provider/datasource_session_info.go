package provider

import (
	"context"
	"fmt"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

var _ datasource.DataSourceWithConfigure = &sessionInfoDataSource{}

// newSessionInfoDataSource is data "fsnetconf_session_info": one NETCONF
// session that only reads the hello and netconf-state. It is the cheapest
// way to check connectivity, capabilities and other sessions from Terraform.
// It also reports how the provider is set up.
func newSessionInfoDataSource() datasource.DataSource { return &sessionInfoDataSource{} }

type sessionInfoDataSource struct {
	pd *providerData
}

type sessionInfoModel struct {
	SessionID             types.Int64  `tfsdk:"session_id"`
	BaseVersions          types.List   `tfsdk:"base_versions"`
	ProtocolCapabilities  types.List   `tfsdk:"protocol_capabilities"`
	ModuleCapabilityCount types.Int64  `tfsdk:"module_capability_count"`
	ConfirmedCommit       types.String `tfsdk:"confirmed_commit"`
	Candidate             types.Bool   `tfsdk:"candidate"`
	RollbackOnError       types.Bool   `tfsdk:"rollback_on_error"`
	Validate              types.Bool   `tfsdk:"validate"`
	WritableRunning       types.Bool   `tfsdk:"writable_running"`
	Startup               types.Bool   `tfsdk:"startup"`
	OtherSessionIDs       types.List   `tfsdk:"other_session_ids"`
	CandidateLocked       types.Bool   `tfsdk:"candidate_locked"`
	CandidateLockedBy     types.Int64  `tfsdk:"candidate_locked_by"`
	RunningLocked         types.Bool   `tfsdk:"running_locked"`
	RunningLockedBy       types.Int64  `tfsdk:"running_locked_by"`
	Warnings              types.List   `tfsdk:"warnings"`
	Build                 types.String `tfsdk:"build"`
	WritableVLANs         types.String `tfsdk:"writable_vlans"`
	WritableInterfaces    types.List   `tfsdk:"writable_interfaces"`
	ProtectedInterfaces   types.List   `tfsdk:"protected_interfaces"`
	ProtectedVLANs        types.String `tfsdk:"protected_vlans"`
	SaveToStartup         types.Bool   `tfsdk:"save_to_startup"`
}

func (d *sessionInfoDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_session_info"
}

func (d *sessionInfoDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Opens one NETCONF session and reports what the switch said in its hello and in " +
			"`netconf-state`: session id, capabilities, other open sessions and datastore locks. Reads nothing else.",
		Attributes: map[string]schema.Attribute{
			"session_id":              schema.Int64Attribute{Computed: true, MarkdownDescription: "Our NETCONF session id."},
			"base_versions":           schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "NETCONF base versions the switch offers (`1.0`, `1.1`)."},
			"protocol_capabilities":   schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "The `urn:ietf:params:netconf:` capability URIs from the hello, sorted."},
			"module_capability_count": schema.Int64Attribute{Computed: true, MarkdownDescription: "How many other capability URIs (YANG modules, features, vendor) the hello carried."},
			"confirmed_commit":        schema.StringAttribute{Computed: true, MarkdownDescription: "`1.1`, `1.0`, or empty if not advertised."},
			"candidate":               schema.BoolAttribute{Computed: true, MarkdownDescription: "`:candidate` advertised."},
			"rollback_on_error":       schema.BoolAttribute{Computed: true, MarkdownDescription: "`:rollback-on-error` advertised."},
			"validate":                schema.BoolAttribute{Computed: true, MarkdownDescription: "`:validate` advertised."},
			"writable_running":        schema.BoolAttribute{Computed: true, MarkdownDescription: "`:writable-running` advertised (never used by the provider)."},
			"startup":                 schema.BoolAttribute{Computed: true, MarkdownDescription: "`:startup` advertised (used only by `save_to_startup`)."},
			"other_session_ids":       schema.ListAttribute{Computed: true, ElementType: types.Int64Type, MarkdownDescription: "Other NETCONF sessions listed in netconf-state (by id only; FSOS reports every username as `NETCONF`)."},
			"candidate_locked":        schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether the candidate datastore is locked (global or partial lock)."},
			"candidate_locked_by":     schema.Int64Attribute{Computed: true, MarkdownDescription: "Session id holding the candidate lock; 0 if unlocked or not named."},
			"running_locked":          schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether the running datastore is locked."},
			"running_locked_by":       schema.Int64Attribute{Computed: true, MarkdownDescription: "Session id holding the running lock; 0 if unlocked or not named."},
			"warnings":                schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "Warnings raised while opening the session."},
			"build":                   schema.StringAttribute{Computed: true, MarkdownDescription: "The provider block's `build`: always `production`."},
			"writable_vlans":          schema.StringAttribute{Computed: true, MarkdownDescription: "The VLANs the provider may put ports into: always `1-4094`. The entries of `protected_vlans` are still never created, renamed or deleted."},
			"writable_interfaces":     schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "Always empty: any port not in `protected_interfaces` is writable."},
			"protected_interfaces":    schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "The provider block's `protected_interfaces`."},
			"protected_vlans":         schema.StringAttribute{Computed: true, MarkdownDescription: "The provider block's `protected_vlans`."},
			"save_to_startup":         schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether every confirmed write is saved to startup."},
		},
	}
}

// Configure receives the provider's client. Terraform calls it before Read.
func (d *sessionInfoDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *sessionInfoDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !requireConfigured(d.pd, &resp.Diagnostics) {
		return
	}
	info, err := d.pd.client.SessionInfo(ctx)
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not read the NETCONF session information", err)
		return
	}
	addWarnings(&resp.Diagnostics, "fsnetconf_session_info", info.Warnings)

	ids := make([]int64, 0, len(info.OtherSessions))
	for _, s := range info.OtherSessions {
		ids = append(ids, int64(s.ID))
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	m := sessionInfoModel{
		SessionID:             types.Int64Value(int64(info.SessionID)),
		ModuleCapabilityCount: types.Int64Value(int64(info.ModuleCapabilityCount)),
		ConfirmedCommit:       types.StringValue(info.ConfirmedCommit),
		Candidate:             types.BoolValue(info.Candidate),
		RollbackOnError:       types.BoolValue(info.RollbackOnError),
		Validate:              types.BoolValue(info.Validate),
		WritableRunning:       types.BoolValue(info.WritableRunning),
		Startup:               types.BoolValue(info.Startup),
		CandidateLocked:       types.BoolValue(info.CandidateLocked),
		CandidateLockedBy:     types.Int64Value(int64(info.CandidateLockedBy)),
		RunningLocked:         types.BoolValue(info.RunningLocked),
		RunningLockedBy:       types.Int64Value(int64(info.RunningLockedBy)),
	}
	var diags = &resp.Diagnostics
	m.BaseVersions = stringList(ctx, info.BaseVersions, diags)
	m.ProtocolCapabilities = stringList(ctx, info.ProtocolCapabilities, diags)
	m.Warnings = stringList(ctx, info.Warnings, diags)
	pol := d.pd.policy
	m.Build = types.StringValue(buildProduction)
	m.WritableVLANs = types.StringValue(fmt.Sprintf("%d-%d", normalize.MinVLAN, normalize.MaxVLAN))
	m.WritableInterfaces = stringList(ctx, nil, diags)
	m.ProtectedInterfaces = stringList(ctx, pol.ProtectedInterfaces(), diags)
	m.ProtectedVLANs = types.StringValue(pol.ProtectedVLANRanges())
	m.SaveToStartup = types.BoolValue(d.pd.client.Settings().SaveToStartup)
	l, dd := types.ListValueFrom(ctx, types.Int64Type, ids)
	diags.Append(dd...)
	m.OtherSessionIDs = l
	if diags.HasError() {
		return
	}
	diags.Append(resp.State.Set(ctx, &m)...)
}
