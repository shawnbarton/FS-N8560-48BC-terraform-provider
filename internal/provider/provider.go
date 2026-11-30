// Package provider is the Terraform side of the provider: the provider
// schema and configuration, the data sources and the resources. It talks to
// the switch only through the netconf package. build.go explains what the
// provider may write.
//
// Terms (Terraform Plugin Framework):
//
//   - The PROVIDER is the plugin as a whole. Terraform calls its Schema (what
//     goes in the provider "fsnetconf" {…} block) and Configure (turn that
//     block into a client the resources can use).
//   - A SCHEMA describes the attributes of a block: their types and whether
//     they are Required, Optional or Computed (set by the provider, not in
//     the configuration). Optional+Computed means "the configuration may
//     set it; if not, the provider fills it in".
//   - A DATA SOURCE (data "fsnetconf_x" "y" {…}) only reads.
//   - A RESOURCE (resource "fsnetconf_x" "y" {…}) is something Terraform
//     manages: Create, Read (refresh), Update, Delete, and optionally Import.
//   - STATE is what Terraform remembers about each resource after the last
//     apply or refresh. A PLAN is the difference between configuration and
//     state.
//   - DIAGNOSTICS are the errors and warnings a provider returns; Terraform
//     prints them.
package provider

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-log/tflog"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/sandbox"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/sshdial"
)

// Environment variables the provider reads.
const (
	EnvHost              = "FSNETCONF_HOST"
	EnvUsername          = "FSNETCONF_USERNAME"
	EnvPassword          = "FSNETCONF_PASSWORD"
	EnvJumpKeyPassphrase = "FSNETCONF_JUMP_KEY_PASSPHRASE"
)

// Defaults applied in Configure (provider schemas cannot declare defaults).
const (
	defaultPort                  = 830
	defaultJumpPort              = 22
	defaultRPCTimeoutSeconds     = 60
	defaultConfirmTimeoutSeconds = 120
	defaultConnectTimeoutSeconds = 15
)

var (
	_ provider.Provider                   = &FSNetconfProvider{}
	_ provider.ProviderWithValidateConfig = &FSNetconfProvider{}
)

// FSNetconfProvider is the provider implementation.
type FSNetconfProvider struct {
	version string
	// hooks is nil in the real binary; only tests set it.
	hooks *testHooks
}

// testHooks lets tests shorten timers. Never set outside tests.
type testHooks struct {
	skipConfirmWait      time.Duration
	skipConfirmWaitExtra time.Duration
	keepalive            time.Duration
	revertSettleWait     time.Duration
	sessionGap           time.Duration
	// sessionEndDir replaces the cache directory for the session end
	// record; "" keeps no record.
	sessionEndDir string
}

// New returns a function that creates the provider; providerserver calls it
// for every Terraform command.
func New(version string) func() provider.Provider {
	return func() provider.Provider {
		return &FSNetconfProvider{version: version}
	}
}

// NewServer returns the provider's protocol server for main.
func NewServer(version string) func() tfprotov6.ProviderServer {
	return providerserver.NewProtocol6(&FSNetconfProvider{version: version})
}

// providerModel maps the provider block to Go. Every field is a framework
// type (types.String, …) because a value can be null (not set) or unknown
// (not known until apply), which plain Go types cannot express.
type providerModel struct {
	Host           types.String `tfsdk:"host"`
	Port           types.Int64  `tfsdk:"port"`
	Username       types.String `tfsdk:"username"`
	Password       types.String `tfsdk:"password"`
	KnownHostsFile types.String `tfsdk:"known_hosts_file"`
	// JumpHost is an object, not a *jumpModel: when the whole object comes
	// from a variable, `terraform validate` sends it unknown, which a Go
	// struct cannot hold. jumpHostFrom converts it once it is known.
	JumpHost              types.Object `tfsdk:"jump_host"`
	ConnectTimeoutSeconds types.Int64  `tfsdk:"connect_timeout_seconds"`
	RPCTimeoutSeconds     types.Int64  `tfsdk:"rpc_timeout_seconds"`
	ConfirmTimeoutSeconds types.Int64  `tfsdk:"confirm_timeout_seconds"`
	OnOtherSessions       types.String `tfsdk:"on_other_sessions"`
	LeftoverCandidate     types.String `tfsdk:"leftover_candidate_changes"`
	LockRunning           types.Bool   `tfsdk:"lock_running"`
	BatchReads            types.Bool   `tfsdk:"batch_reads"`
	TestSkipConfirm       types.String `tfsdk:"test_skip_confirm"`
	Build                 types.String `tfsdk:"build"`
	ProtectedInterfaces   types.List   `tfsdk:"protected_interfaces"`
	ProtectedVLANs        types.String `tfsdk:"protected_vlans"`
	SaveToStartup         types.Bool   `tfsdk:"save_to_startup"`
}

type jumpModel struct {
	Host           types.String `tfsdk:"host"`
	Port           types.Int64  `tfsdk:"port"`
	Username       types.String `tfsdk:"username"`
	PrivateKeyFile types.String `tfsdk:"private_key_file"`
}

// jumpHostFrom converts the jump_host object; nil when there is none, or
// while it is unknown (Configure refuses that).
func jumpHostFrom(ctx context.Context, v types.Object, diags *diag.Diagnostics) *jumpModel {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	var j jumpModel
	diags.Append(v.As(ctx, &j, basetypes.ObjectAsOptions{})...)
	if diags.HasError() {
		return nil
	}
	return &j
}

// Metadata sets the type name prefix: resources are "fsnetconf_…".
func (p *FSNetconfProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "fsnetconf"
	resp.Version = p.version
}

// Schema describes the provider block.
func (p *FSNetconfProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Provider for an FS N8560 switch over NETCONF. It writes any port and VLAN its resources cover, " +
			"except what `protected_interfaces` and `protected_vlans` list. The provider block must say `build = \"production\"`.",
		Attributes: map[string]schema.Attribute{
			"build": schema.StringAttribute{
				MarkdownDescription: "Must be `production`. The provider refuses to start without it: nothing but " +
					"`protected_interfaces` and `protected_vlans` limits what a configuration may change, and this setting makes " +
					"every configuration say that it was written for such a provider.",
				Optional:   true,
				Validators: []validator.String{stringOneOf(buildProduction)},
			},
			"protected_interfaces": schema.ListAttribute{
				MarkdownDescription: "Ports and interfaces the provider must never write, as NETCONF short " +
					"names, e.g. `[\"TF0/5\", \"Vl100\", \"Mg0\"]`. A speed group that contains one is protected too. " +
					"Refused at plan time and again on the XML before it is sent. Default: none.",
				ElementType: types.StringType,
				Optional:    true,
			},
			"protected_vlans": schema.StringAttribute{
				MarkdownDescription: "VLANs whose entry the provider must never create, rename or delete, " +
					"e.g. `\"1,100\"`. Ports may still carry them (access, native or trunk VLAN). Default: none.",
				Optional: true,
			},
			"save_to_startup": schema.BoolAttribute{
				MarkdownDescription: "After every confirmed write, copy running to startup (`<copy-config>`), " +
					"so the change survives a reload. A failed save is a warning: the change itself is committed. The save copies " +
					"the whole of running, and happens only with a write: switching this on saves nothing until the next change. " +
					"Default false: changes live in running only, and a reload loses them.",
				Optional: true,
			},
			"host": schema.StringAttribute{
				MarkdownDescription: "Switch address as seen from the jump host (or from this machine without one). " +
					"Or set `" + EnvHost + "`.",
				Optional: true,
			},
			"port": schema.Int64Attribute{
				MarkdownDescription: fmt.Sprintf("NETCONF SSH port. Default %d.", defaultPort),
				Optional:            true,
				Validators:          []validator.Int64{int64Between(1, 65535)},
			},
			"username": schema.StringAttribute{
				MarkdownDescription: "Switch login. Or set `" + EnvUsername + "`.",
				Optional:            true,
			},
			"password": schema.StringAttribute{
				MarkdownDescription: "Switch password (password login only). Prefer `" + EnvPassword + "`.",
				Optional:            true,
				Sensitive:           true,
			},
			"known_hosts_file": schema.StringAttribute{
				MarkdownDescription: "known_hosts file holding the switch's (and the jump host's) host key. " +
					"Default `~/.ssh/known_hosts` (`%USERPROFILE%\\.ssh\\known_hosts` on Windows). The check cannot be disabled.",
				Optional: true,
			},
			"jump_host": schema.SingleNestedAttribute{
				MarkdownDescription: "SSH jump host. The switch connection is tunnelled through it (no ProxyCommand). " +
					"The key's passphrase, if any, comes from `" + EnvJumpKeyPassphrase + "`.",
				Optional: true,
				Attributes: map[string]schema.Attribute{
					"host":             schema.StringAttribute{Required: true, MarkdownDescription: "Jump host address."},
					"port":             schema.Int64Attribute{Optional: true, MarkdownDescription: "Default 22.", Validators: []validator.Int64{int64Between(1, 65535)}},
					"username":         schema.StringAttribute{Required: true, MarkdownDescription: "Jump host login."},
					"private_key_file": schema.StringAttribute{Required: true, MarkdownDescription: "Private key for the jump host, e.g. `~/.ssh/id_rsa`."},
				},
			},
			"connect_timeout_seconds": schema.Int64Attribute{
				MarkdownDescription: fmt.Sprintf("Timeout for each SSH leg (connect, handshake, login). Default %d.", defaultConnectTimeoutSeconds),
				Optional:            true,
				Validators:          []validator.Int64{int64Between(1, 300)},
			},
			"rpc_timeout_seconds": schema.Int64Attribute{
				MarkdownDescription: fmt.Sprintf("Timeout for every NETCONF RPC. On timeout the connection is dropped. Default %d.", defaultRPCTimeoutSeconds),
				Optional:            true,
				Validators:          []validator.Int64{int64Between(5, 600)},
			},
			"confirm_timeout_seconds": schema.Int64Attribute{
				MarkdownDescription: fmt.Sprintf("confirm-timeout of every confirmed commit, %d-%d. Default %d.",
					int(netconf.MinConfirmTimeout.Seconds()), int(netconf.MaxConfirmTimeout.Seconds()), defaultConfirmTimeoutSeconds),
				Optional:   true,
				Validators: []validator.Int64{int64Between(int64(netconf.MinConfirmTimeout.Seconds()), int64(netconf.MaxConfirmTimeout.Seconds()))},
			},
			"on_other_sessions": schema.StringAttribute{
				MarkdownDescription: "What to do when another NETCONF session is open: `error` (default) or `warn`.",
				Optional:            true,
				Validators:          []validator.String{stringOneOf("error", "warn")},
			},
			"leftover_candidate_changes": schema.StringAttribute{
				MarkdownDescription: "Uncommitted changes already in the shared candidate datastore before a write: " +
					"`discard` (default; always discard them after taking the lock, so the commit carries only this change) or " +
					"`stop` (fail and change nothing if the objects being changed differ; leftovers elsewhere cannot be seen).",
				Optional:   true,
				Validators: []validator.String{stringOneOf("discard", "stop")},
			},
			"lock_running": schema.BoolAttribute{
				MarkdownDescription: "Also lock `<running>` during writes (RFC 6241 Appendix E). Default false.",
				Optional:            true,
			},
			"batch_reads": schema.BoolAttribute{
				MarkdownDescription: "Refresh every VLAN and port in one NETCONF session and one filtered read, shared by all " +
					"the resources and data sources of a Terraform run, instead of one session each. Any write discards " +
					"the shared copy; writes always read the switch afresh. Default true; set false for one session per resource.",
				Optional: true,
			},
			"test_skip_confirm": schema.StringAttribute{
				MarkdownDescription: "Rollback test only: `off` (default), `drop` or `wait`. `drop` ends the session without the " +
					"confirming commit, `wait` lets the confirm-timeout expire; either way the switch must revert the change. " +
					"Also requires the environment variable `" + netconf.SkipConfirmEnvVar + "=1`.",
				Optional:   true,
				Validators: []validator.String{stringOneOf("off", "drop", "wait")},
			},
		},
	}
}

// ValidateConfig runs checks that need more than one attribute, before
// Configure.
func (p *FSNetconfProvider) ValidateConfig(ctx context.Context, req provider.ValidateConfigRequest, resp *provider.ValidateConfigResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	checkBuildSettings(cfg, &resp.Diagnostics)
	if !cfg.TestSkipConfirm.IsNull() && !cfg.TestSkipConfirm.IsUnknown() && cfg.TestSkipConfirm.ValueString() != "off" &&
		os.Getenv(netconf.SkipConfirmEnvVar) != "1" {
		resp.Diagnostics.AddAttributeError(path.Root("test_skip_confirm"),
			"test_skip_confirm needs the environment variable too",
			fmt.Sprintf("test_skip_confirm = %q deliberately leaves a commit unconfirmed. It is only honoured when %s=1 is also set, "+
				"so that it cannot be switched on by configuration alone.", cfg.TestSkipConfirm.ValueString(), netconf.SkipConfirmEnvVar))
	}
}

// checkBuildSettings refuses a provider block that does not say
// build = "production" (see build.go).
func checkBuildSettings(cfg providerModel, diags *diag.Diagnostics) {
	if cfg.Build.IsUnknown() || cfg.Build.ValueString() == buildProduction {
		return
	}
	diags.AddAttributeError(path.Root("build"), "The provider block must say build = \"production\"",
		"The fsnetconf provider writes any port and VLAN its resources cover, except what protected_interfaces and protected_vlans "+
			"list. The provider block does not say build = \"production\", so nothing was done. Add build = \"production\" "+
			"to the provider block.")
}

// Configure turns the provider block into a netconf.Client shared by all
// resources and data sources. It does not connect to the switch: the first
// data source or resource operation does.
func (p *FSNetconfProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// Terraform validates the block first; checked again here, because a
	// block without build = "production" must never connect.
	checkBuildSettings(cfg, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	// Connecting needs every value known: one that is unknown at plan time
	// (e.g. computed from another resource) is refused.
	for name, v := range map[string]interface{ IsUnknown() bool }{
		"host": cfg.Host, "port": cfg.Port, "username": cfg.Username, "password": cfg.Password,
		"known_hosts_file": cfg.KnownHostsFile, "build": cfg.Build,
		"protected_interfaces": cfg.ProtectedInterfaces, "protected_vlans": cfg.ProtectedVLANs, "save_to_startup": cfg.SaveToStartup,
	} {
		if v.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root(name), "Value must be known when the provider is configured",
				"The fsnetconf provider needs "+name+" before it can connect; do not derive it from a resource that is not yet created.")
		}
	}
	// The jump host too: an unknown value reads as "" or 0, and an unknown
	// port would silently become the default 22, i.e. a different SSH server.
	if cfg.JumpHost.IsUnknown() {
		resp.Diagnostics.AddAttributeError(path.Root("jump_host"), "Value must be known when the provider is configured",
			"The fsnetconf provider needs jump_host before it can connect; do not derive it from a resource that is not yet created.")
	}
	jump := jumpHostFrom(ctx, cfg.JumpHost, &resp.Diagnostics)
	if j := jump; j != nil {
		for name, v := range map[string]interface{ IsUnknown() bool }{
			"host": j.Host, "port": j.Port, "username": j.Username, "private_key_file": j.PrivateKeyFile,
		} {
			if v.IsUnknown() {
				resp.Diagnostics.AddAttributeError(path.Root("jump_host").AtName(name), "Value must be known when the provider is configured",
					"The fsnetconf provider needs jump_host."+name+" before it can connect; do not derive it from a resource that is not yet created.")
			}
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}

	host := stringOrEnv(cfg.Host, EnvHost)
	user := stringOrEnv(cfg.Username, EnvUsername)
	password := stringOrEnv(cfg.Password, EnvPassword)
	if host == "" {
		resp.Diagnostics.AddAttributeError(path.Root("host"), "Missing switch address", "Set host in the provider block or "+EnvHost+".")
	}
	if user == "" {
		resp.Diagnostics.AddAttributeError(path.Root("username"), "Missing switch username", "Set username in the provider block or "+EnvUsername+".")
	}
	if password == "" {
		resp.Diagnostics.AddAttributeError(path.Root("password"), "Missing switch password",
			"Set "+EnvPassword+" (preferred) or password in the provider block.")
	}

	knownHosts := cfg.KnownHostsFile.ValueString()
	if knownHosts == "" {
		var err error
		if knownHosts, err = sshdial.DefaultKnownHostsFile(); err != nil {
			resp.Diagnostics.AddAttributeError(path.Root("known_hosts_file"), "Cannot find the default known_hosts file", err.Error())
		}
	}

	policy := policyFrom(ctx, cfg, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}

	dcfg := sshdial.Config{
		Host:           host,
		Port:           int(int64OrDefault(cfg.Port, defaultPort)),
		User:           user,
		Password:       password,
		KnownHostsFile: knownHosts,
		ConnectTimeout: time.Duration(int64OrDefault(cfg.ConnectTimeoutSeconds, defaultConnectTimeoutSeconds)) * time.Second,
		Logf: func(format string, args ...any) {
			tflog.Debug(ctx, "fsnetconf ssh: "+fmt.Sprintf(format, args...))
		},
	}
	if jump != nil {
		dcfg.Jump = &sshdial.JumpConfig{
			Host:                 jump.Host.ValueString(),
			Port:                 int(int64OrDefault(jump.Port, defaultJumpPort)),
			User:                 jump.Username.ValueString(),
			PrivateKeyFile:       jump.PrivateKeyFile.ValueString(),
			PrivateKeyPassphrase: os.Getenv(EnvJumpKeyPassphrase),
		}
	}
	dialer, err := sshdial.New(dcfg)
	if err != nil {
		resp.Diagnostics.AddError("Invalid SSH settings", err.Error())
		return
	}

	settings := netconf.Settings{
		RPCTimeout:      time.Duration(int64OrDefault(cfg.RPCTimeoutSeconds, defaultRPCTimeoutSeconds)) * time.Second,
		ConfirmTimeout:  time.Duration(int64OrDefault(cfg.ConfirmTimeoutSeconds, defaultConfirmTimeoutSeconds)) * time.Second,
		OnOtherSessions: netconf.OtherSessionsPolicy(stringOrDefault(cfg.OnOtherSessions, string(netconf.OtherSessionsError))),
		Leftover:        netconf.LeftoverPolicy(stringOrDefault(cfg.LeftoverCandidate, string(netconf.LeftoverDiscard))),
		LockRunning:     cfg.LockRunning.ValueBool(),
		TestSkipConfirm: netconf.SkipConfirmMode(stringOrDefault(cfg.TestSkipConfirm, string(netconf.SkipConfirmOff))),
		SaveToStartup:   cfg.SaveToStartup.ValueBool(),
	}
	if p.hooks != nil {
		settings.SkipConfirmWaitTimeoutOverride = p.hooks.skipConfirmWait
		settings.SkipConfirmWaitExtraOverride = p.hooks.skipConfirmWaitExtra
		settings.KeepaliveIntervalOverride = p.hooks.keepalive
		settings.RevertSettleWaitOverride = p.hooks.revertSettleWait
		settings.SessionGapOverride = p.hooks.sessionGap
	}
	settings.SessionEndFile = p.sessionEndFile(ctx, dcfg.Host, dcfg.Port)

	client, err := netconf.NewClient(dialer, policy, settings, tflogLogger{})
	if err != nil {
		resp.Diagnostics.AddError("Invalid provider settings", err.Error())
		return
	}

	data := &providerData{
		client: client,
		policy: policy,
	}
	// On unless set to false.
	if cfg.BatchReads.IsNull() || cfg.BatchReads.ValueBool() {
		data.snapshot = &refreshSnapshot{}
	}
	resp.DataSourceData = data
	resp.ResourceData = data
}

// policyFrom builds the policy every write is checked against: the provider
// block's protections.
func policyFrom(ctx context.Context, cfg providerModel, diags *diag.Diagnostics) *sandbox.Policy {
	var protected []string
	if !cfg.ProtectedInterfaces.IsNull() {
		diags.Append(cfg.ProtectedInterfaces.ElementsAs(ctx, &protected, false)...)
	}
	if diags.HasError() {
		return nil
	}
	policy, err := sandbox.NewProduction(sandbox.ProductionOptions{ProtectedInterfaces: protected, ProtectedVLANs: cfg.ProtectedVLANs.ValueString()})
	if err != nil {
		diags.AddError("Invalid protections", err.Error())
		return nil
	}
	return policy
}

// Resources lists the managed resource types.
func (p *FSNetconfProvider) Resources(_ context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newVLANResource,
		newInterfaceResource,
		newInterfaceSwitchportResource,
		newPortSpeedGroupResource,
		newInterfaceSpeedResource,
		// Link aggregation.
		newAggregatePortResource,
		newAggregatePortMemberResource,
		newLACPResource,
	}
}

// DataSources lists the data source types.
func (p *FSNetconfProvider) DataSources(_ context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{
		newSessionInfoDataSource,
		newVLANsDataSource,
		newInterfaceDataSource,
	}
}

// providerData is what Configure hands to every resource and data source.
type providerData struct {
	client *netconf.Client
	policy *sandbox.Policy
	// snapshot is the batched refresh (batch_reads); nil when off.
	snapshot *refreshSnapshot
}

// tflogLogger sends netconf's log lines to Terraform's log (TF_LOG=DEBUG).
type tflogLogger struct{}

func (tflogLogger) Debug(ctx context.Context, msg string, fields map[string]any) {
	tflog.Debug(ctx, msg, fields)
}

func (tflogLogger) Warn(ctx context.Context, msg string, fields map[string]any) {
	tflog.Warn(ctx, msg, fields)
}

func stringOrEnv(v types.String, env string) string {
	if !v.IsNull() && v.ValueString() != "" {
		return v.ValueString()
	}
	return os.Getenv(env)
}

func stringOrDefault(v types.String, def string) string {
	if v.IsNull() || v.ValueString() == "" {
		return def
	}
	return v.ValueString()
}

func int64OrDefault(v types.Int64, def int64) int64 {
	if v.IsNull() {
		return def
	}
	return v.ValueInt64()
}

// sessionEndFile is where the provider's processes record when their last
// session to host:port ended, so the session gap holds between the processes
// Terraform starts for one command: a small file in the account's cache
// directory (%LocalAppData% on Windows, ~/.cache on Linux), or in the
// temporary directory if there is none. "" if neither can be used: then
// each process knows only its own sessions.
func (p *FSNetconfProvider) sessionEndFile(ctx context.Context, host string, port int) string {
	dir := ""
	if p.hooks != nil {
		if dir = p.hooks.sessionEndDir; dir == "" {
			return ""
		}
	} else {
		base, err := os.UserCacheDir()
		if err != nil {
			base = os.TempDir()
		}
		dir = filepath.Join(base, "terraform-provider-fsnetconf")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		tflog.Warn(ctx, "fsnetconf cannot keep a session end record: each Terraform stage spaces only its own sessions", map[string]any{"error": err.Error()})
		return ""
	}
	return filepath.Join(dir, sessionEndFileName(host, port))
}

// sessionEndFileName names the record for host:port, with every character
// that is not a letter, digit, dot or hyphen replaced by "_" (an IPv6
// address's colons are not allowed in Windows file names).
func sessionEndFileName(host string, port int) string {
	safe := strings.Map(func(r rune) rune {
		if r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return r
		}
		return '_'
	}, host)
	return fmt.Sprintf("last-session-end_%s_%d", safe, port)
}
