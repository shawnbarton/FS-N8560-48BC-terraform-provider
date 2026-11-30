package provider

// A CUSTOM TYPE for VLAN range strings: any spelling of a set of VLANs
// compares equal to any other spelling of the same set.
//
// Terraform compares strings byte for byte, so "all" and "1-4094" would look
// different. A custom type can tell the framework that two values mean the
// same thing ("semantic equality"). The framework then keeps the value the
// configuration wrote in state when the switch reports an equivalent one:
//
//   - after Create/Update: planned "all", switch reports "1-4094" -> state "all"
//   - after Read (refresh): state "all", switch reports "1-4094" -> stays "all"
//
// so there is no perpetual diff. (The framework does not apply semantic
// equality while planning, so the first plan after an import may show a
// no-op update from the switch's spelling to yours.)

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/attr/xattr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

var (
	_ basetypes.StringTypable                    = vlanRangesType{}
	_ basetypes.StringValuableWithSemanticEquals = vlanRangesValue{}
	_ xattr.ValidateableAttribute                = vlanRangesValue{}
)

// vlanRangesType is the attribute type; vlanRangesValue its values.
type vlanRangesType struct{ basetypes.StringType }

func (t vlanRangesType) Equal(o attr.Type) bool {
	other, ok := o.(vlanRangesType)
	return ok && t.StringType.Equal(other.StringType)
}

func (t vlanRangesType) String() string { return "vlanRangesType" }

func (t vlanRangesType) ValueFromString(_ context.Context, in basetypes.StringValue) (basetypes.StringValuable, diag.Diagnostics) {
	return vlanRangesValue{StringValue: in}, nil
}

func (t vlanRangesType) ValueFromTerraform(ctx context.Context, in tftypes.Value) (attr.Value, error) {
	v, err := t.StringType.ValueFromTerraform(ctx, in)
	if err != nil {
		return nil, err
	}
	sv, ok := v.(basetypes.StringValue)
	if !ok {
		return nil, fmt.Errorf("unexpected value type %T", v)
	}
	vv, diags := t.ValueFromString(ctx, sv)
	if diags.HasError() {
		return nil, fmt.Errorf("converting value: %v", diags)
	}
	return vv, nil
}

func (t vlanRangesType) ValueType(context.Context) attr.Value { return vlanRangesValue{} }

type vlanRangesValue struct{ basetypes.StringValue }

func (v vlanRangesValue) Equal(o attr.Value) bool {
	other, ok := o.(vlanRangesValue)
	return ok && v.StringValue.Equal(other.StringValue)
}

func (v vlanRangesValue) Type(context.Context) attr.Type { return vlanRangesType{} }

// StringSemanticEquals reports whether both values describe the same set of
// VLANs. Unparsable values are never equal to anything else.
func (v vlanRangesValue) StringSemanticEquals(_ context.Context, newValuable basetypes.StringValuable) (bool, diag.Diagnostics) {
	other, ok := newValuable.(vlanRangesValue)
	if !ok {
		return false, nil
	}
	a, errA := parseVLANRangesAttr(v.ValueString())
	b, errB := parseVLANRangesAttr(other.ValueString())
	if errA != nil || errB != nil {
		return false, nil
	}
	return a.Equal(b), nil
}

// ValidateAttribute rejects syntax errors at plan time.
func (v vlanRangesValue) ValidateAttribute(_ context.Context, req xattr.ValidateAttributeRequest, resp *xattr.ValidateAttributeResponse) {
	if v.IsNull() || v.IsUnknown() {
		return
	}
	if _, err := parseVLANRangesAttr(v.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid VLAN range", err.Error())
	}
}

// newVLANRanges wraps a string; "" means the empty set (no allowed list).
func newVLANRanges(s string) vlanRangesValue {
	return vlanRangesValue{StringValue: basetypes.NewStringValue(s)}
}

// parseVLANRangesAttr is normalize.ParseVLANRanges, plus "" for the empty
// set (an access port has no allowed list).
func parseVLANRangesAttr(s string) (normalize.VLANSet, error) {
	if strings.TrimSpace(s) == "" {
		return normalize.VLANSet{}, nil
	}
	return normalize.ParseVLANRanges(s)
}
