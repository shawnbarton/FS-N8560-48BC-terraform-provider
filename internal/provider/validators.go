package provider

// Validators run at plan time (terraform validate / plan), before anything
// is sent to the switch. They are the first of the two policy checks; the
// netconf package checks the actual XML again before sending.
//
// These are small hand-written validators instead of the separate
// terraform-plugin-framework-validators module, to keep the dependencies to
// what the provider needs.

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
)

// stringOneOf accepts only the listed values.
func stringOneOf(values ...string) validator.String { return oneOfValidator{values: values} }

type oneOfValidator struct{ values []string }

func (v oneOfValidator) Description(context.Context) string {
	return "value must be one of: " + strings.Join(quoteAll(v.values), ", ")
}

func (v oneOfValidator) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v oneOfValidator) ValidateString(ctx context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	got := req.ConfigValue.ValueString()
	for _, want := range v.values {
		if got == want {
			return
		}
	}
	resp.Diagnostics.AddAttributeError(req.Path, "Invalid value", fmt.Sprintf("%q is not allowed: %s.", got, v.Description(ctx)))
}

// int64Between accepts lo..hi inclusive.
func int64Between(lo, hi int64) validator.Int64 { return betweenValidator{lo: lo, hi: hi} }

type betweenValidator struct{ lo, hi int64 }

func (v betweenValidator) Description(context.Context) string {
	return fmt.Sprintf("value must be between %d and %d", v.lo, v.hi)
}

func (v betweenValidator) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v betweenValidator) ValidateInt64(ctx context.Context, req validator.Int64Request, resp *validator.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if n := req.ConfigValue.ValueInt64(); n < v.lo || n > v.hi {
		resp.Diagnostics.AddAttributeError(req.Path, "Value out of range", fmt.Sprintf("%d: %s.", n, v.Description(ctx)))
	}
}

func quoteAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}
