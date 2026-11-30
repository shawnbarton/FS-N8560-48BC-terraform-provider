package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
)

var _ datasource.DataSourceWithConfigure = &vlansDataSource{}

// newVLANsDataSource is data "fsnetconf_vlans": every VLAN's id and name, in
// one narrow read.
func newVLANsDataSource() datasource.DataSource { return &vlansDataSource{} }

type vlansDataSource struct {
	pd *providerData
}

type vlansModel struct {
	Scope types.String `tfsdk:"scope"`
	VLANs []vlanItem   `tfsdk:"vlans"`
}

type vlanItem struct {
	ID   types.Int64  `tfsdk:"id"`
	Name types.String `tfsdk:"name"`
}

func (d *vlansDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_vlans"
}

func (d *vlansDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "VLAN ids and names from `<running>` (`/bridge/vlan/entry/{id,name}` only). Reads every VLAN.",
		Attributes: map[string]schema.Attribute{
			"scope": schema.StringAttribute{Computed: true, MarkdownDescription: "What was read: always `all`."},
			"vlans": schema.ListNestedAttribute{
				Computed:            true,
				MarkdownDescription: "VLANs found, sorted by id.",
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"id":   schema.Int64Attribute{Computed: true},
						"name": schema.StringAttribute{Computed: true},
					},
				},
			},
		},
	}
}

func (d *vlansDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.pd = providerDataFrom(req.ProviderData, &resp.Diagnostics)
}

func (d *vlansDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	if !requireConfigured(d.pd, &resp.Diagnostics) {
		return
	}
	// Every VLAN: exactly what the batched snapshot holds.
	data, err := d.pd.read(ctx, "fsnetconf_vlans", true, fsmodel.FilterVLANs(), &resp.Diagnostics)
	if err != nil {
		addNetconfError(&resp.Diagnostics, "Could not read VLANs", err)
		return
	}

	m := vlansModel{Scope: types.StringValue("all"), VLANs: []vlanItem{}}
	for _, v := range data.SortedVLANs() {
		item := vlanItem{ID: types.Int64Value(int64(v.ID)), Name: types.StringNull()}
		if v.Name != nil {
			item.Name = types.StringValue(*v.Name)
		}
		m.VLANs = append(m.VLANs, item)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
