package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

var _ datasource.DataSourceWithConfigure = &interfaceDataSource{}

// newInterfaceDataSource is data "fsnetconf_interface": the settings of one
// port that the provider manages, in one narrow read (never the whole
// interface: it carries ~15 augments, including OSPF keys).
func newInterfaceDataSource() datasource.DataSource { return &interfaceDataSource{} }

type interfaceDataSource struct {
	pd *providerData
}

type interfaceDataModel struct {
	Name              types.String `tfsdk:"name"`
	Description       types.String `tfsdk:"description"`
	Enable            types.Bool   `tfsdk:"enable"`
	MTU               types.Int64  `tfsdk:"mtu"`
	Switchport        types.Bool   `tfsdk:"switchport"`
	Mode              types.String `tfsdk:"mode"`
	ModeCode          types.Int64  `tfsdk:"mode_code"`
	PVID              types.Int64  `tfsdk:"pvid"`
	TrunkAllowedVLANs types.String `tfsdk:"trunk_allowed_vlans"`
	AllowVLANAdd      types.List   `tfsdk:"allow_vlan_add"`
	AllowVLANRemove   types.List   `tfsdk:"allow_vlan_remove"`
	Hybrid            types.Bool   `tfsdk:"hybrid"`
}

func (d *interfaceDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_interface"
}

func (d *interfaceDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "One port's description, enable, MTU and switchport settings from `<running>`. Reads any port.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Required:            true,
				MarkdownDescription: "NETCONF short port name, e.g. `TF0/5` (not `TFGigabitEthernet 0/5`).",
				Validators:          []validator.String{interfaceNameValidator(false)},
			},
			"description": schema.StringAttribute{Computed: true, MarkdownDescription: "Description; empty when the switch omits the leaf."},
			"enable":      schema.BoolAttribute{Computed: true, MarkdownDescription: "Administrative state (`false` = shutdown)."},
			"mtu":         schema.Int64Attribute{Computed: true, MarkdownDescription: "MTU in bytes, as reported over NETCONF."},
			"switchport":  schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether the port has bridge switchport settings."},
			"mode":        schema.StringAttribute{Computed: true, MarkdownDescription: "`access`, `trunk` or `other(N)`; null without switchport."},
			"mode_code":   schema.Int64Attribute{Computed: true, MarkdownDescription: "Raw `swport/mode` code (1 access, 2 trunk, 7 hybrid, …)."},
			"pvid":        schema.Int64Attribute{Computed: true, MarkdownDescription: "`swport/pvid`: the access VLAN of an access port, the native VLAN of a trunk."},
			"trunk_allowed_vlans": schema.StringAttribute{Computed: true,
				MarkdownDescription: "`allow-vlan/add-vlan` as a canonical range (`all` is reported as `1-4094`); null if absent. On this switch `add-vlan` is a trunk's effective allowed set and `rmv-vlan` its exact complement; both raw lists are in `allow_vlan_add` and `allow_vlan_remove`."},
			"allow_vlan_add":    schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "Raw `allow-vlan/add-vlan` entries."},
			"allow_vlan_remove": schema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "Raw `allow-vlan/rmv-vlan` entries."},
			"hybrid":            schema.BoolAttribute{Computed: true, MarkdownDescription: "Whether `hybrid-vlan` settings are present."},
		},
	}
}

func (d *interfaceDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *interfaceDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !requireConfigured(d.pd, &resp.Diagnostics) {
		return
	}
	var m interfaceDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := m.Name.ValueString()

	data, err := d.pd.read(ctx, "fsnetconf_interface", d.pd.inSnapshotPort(name), fsmodel.FilterInterfaceAll(name), &resp.Diagnostics)
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not read port "+name, err)
		return
	}
	i, ok := data.Interface(name)
	if !ok {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Port not found",
			fmt.Sprintf("The switch returned no interface named %q.", name))
		return
	}

	m.Description = types.StringValue(derefString(i.Description)) // absent means ""
	m.Enable = boolPtrValue(i.Enable)
	m.MTU = uint32PtrValue(i.MTU)
	m.Switchport = types.BoolValue(i.Swport != nil)
	m.Mode, m.ModeCode, m.PVID = types.StringNull(), types.Int64Null(), types.Int64Null()
	m.TrunkAllowedVLANs = types.StringNull()
	m.Hybrid = types.BoolValue(false)
	var add, rmv []string
	if sp := i.Swport; sp != nil {
		if sp.Mode != nil {
			m.Mode = types.StringValue(fsmodel.SwportModeName(*sp.Mode))
			m.ModeCode = types.Int64Value(int64(*sp.Mode))
		}
		m.PVID = uint32PtrValue(sp.PVID)
		add, rmv = sp.AllowAddVLAN, sp.AllowRmvVLAN
		if sp.HasAllowVLAN && len(add) > 0 {
			if set, err := normalize.ParseVLANLeafList(add); err == nil {
				m.TrunkAllowedVLANs = types.StringValue(set.String())
			} else {
				resp.Diagnostics.AddWarning("Unparsable allowed-VLAN list",
					fmt.Sprintf("%s add-vlan %q: %v; reporting it unchanged.", name, add, err))
				m.TrunkAllowedVLANs = types.StringValue(strings.Join(add, ","))
			}
		}
		m.Hybrid = types.BoolValue(sp.HasHybridVLAN)
	}
	m.AllowVLANAdd = stringList(ctx, add, &resp.Diagnostics)
	m.AllowVLANRemove = stringList(ctx, rmv, &resp.Diagnostics)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func boolPtrValue(p *bool) types.Bool {
	if p == nil {
		return types.BoolNull()
	}
	return types.BoolValue(*p)
}

func uint32PtrValue(p *uint32) types.Int64 {
	if p == nil {
		return types.Int64Null()
	}
	return types.Int64Value(int64(*p))
}
