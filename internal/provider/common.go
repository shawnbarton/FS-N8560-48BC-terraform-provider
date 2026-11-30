package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/netconf"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/sandbox"
)

// providerDataFrom extracts what Configure produced. Terraform may call a
// resource's or data source's Configure before the provider is configured
// (e.g. during validate); then data is nil and nothing is reported.
func providerDataFrom(data any, diags *diag.Diagnostics) *providerData {
	if data == nil {
		return nil
	}
	pd, ok := data.(*providerData)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("expected *providerData, got %T (internal error)", data))
		return nil
	}
	return pd
}

// requireConfigured reports an error if the provider was not configured
// (pd == nil) when an operation that needs the switch runs.
func requireConfigured(pd *providerData, diags *diag.Diagnostics) bool {
	if pd == nil {
		diags.AddError("Provider not configured", "The fsnetconf provider was not configured (internal error).")
		return false
	}
	return true
}

// addNetconfError turns an error from the netconf package into a diagnostic
// that says what happened and what to do. summary is the short title, e.g.
// "Could not create VLAN 100".
func addNetconfError(diags *diag.Diagnostics, summary string, err error) {
	var e *netconf.Error
	if !errors.As(err, &e) {
		diags.AddError(summary, err.Error())
		return
	}
	var b strings.Builder
	b.WriteString(e.Msg)
	if e.Op != "" {
		fmt.Fprintf(&b, "\n\nStep: %s", e.Op)
	}
	if e.SessionID != 0 {
		fmt.Fprintf(&b, " (NETCONF session %d)", e.SessionID)
	}
	if e.Committed != "" {
		fmt.Fprintf(&b, "\nCommitted (this change only): %s", e.Committed)
	}
	if e.Revert != "" {
		fmt.Fprintf(&b, "\nRevert: %s", e.Revert)
	}
	if e.Committed != "" {
		// Each resource is its own transaction: an apply that fails here may
		// already have committed other resources.
		b.WriteString("\n\nEach resource is written in its own NETCONF transaction. Changes that Terraform reported " +
			"complete earlier in this run are committed on the switch; this error concerns only the change above.")
	}
	if e.SessionMayBeStuck {
		b.WriteString("\n\nA NETCONF session may now be stuck on the switch (see above). Do not run Terraform again until it is gone.")
	}
	if e.Err != nil && !strings.Contains(b.String(), e.Err.Error()) {
		fmt.Fprintf(&b, "\n\nDetails: %s", e.Err.Error())
	}
	diags.AddError(fmt.Sprintf("%s [%s]", summary, e.Kind), b.String())
}

// addWarnings reports warnings from a netconf.Result or SessionInfo.
func addWarnings(diags *diag.Diagnostics, summary string, warnings []string) {
	for _, w := range warnings {
		diags.AddWarning(summary, w)
	}
}

// ---------------------------------------------------------------------------
// Plan-time policy validators (the first of the two checks).
//
// Validators run before the provider is configured (for example during
// `terraform validate`), so they check against planPolicy: the facts about
// the switch only. Resources check the provider block's protections in
// ModifyPlan, and the netconf package checks the XML before sending.
// ---------------------------------------------------------------------------

// refusalTitle names a policy refusal in a diagnostic. what is "Port",
// "VLAN" or "Speed group". It says whether the operator protected it or the
// switch does not allow it.
func refusalTitle(err error, what string) string {
	if errors.Is(err, sandbox.ErrProtected) {
		return what + " protected by the provider configuration"
	}
	return what + " not allowed"
}

// refuseDestroyIfNotAllowed fails a plan that destroys a resource whose
// destroy writes something the policy does not allow, such as a protected
// port. The write would be refused at apply anyway (the wire guard checks
// the XML); this says so at plan time, with the way out. err is the policy's
// answer for the object the destroy writes.
func refuseDestroyIfNotAllowed(pd *providerData, err error, what string, diags *diag.Diagnostics) {
	if pd == nil || err == nil {
		return
	}
	diags.AddError(refusalTitle(err, what), err.Error()+
		". Destroying this resource would write it, to put back what it had before Terraform managed it, and the "+
		"provider configuration does not allow that. To stop managing it without changing the switch, run terraform "+
		"state rm with the resource address shown above (in Windows PowerShell 5.1, escape the inner double quotes: "+
		"'fsnetconf_interface.this[\\\"TF0/5\\\"]').")
}

// interfaceNameValidator checks that a port name is a NETCONF short name
// (with a hint for CLI long names) and, if writable is true, that
// planPolicy lets the provider write it.
func interfaceNameValidator(writable bool) validator.String {
	return ifNameValidator{writable: writable}
}

type ifNameValidator struct {
	writable bool
}

func (v ifNameValidator) Description(context.Context) string {
	return "a NETCONF short port name such as TF0/5 or Ag10"
}

func (v ifNameValidator) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v ifNameValidator) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	name := req.ConfigValue.ValueString()
	if !normalize.IsShortInterfaceName(name) {
		detail := fmt.Sprintf("%q is not a NETCONF short port name. The switch names ports TF0/1-TF0/48, Hu0/49-Hu0/56, Vl<n>, Mg0, Nu0, "+
			"and aggregate ports Ag<n>, over NETCONF.", name)
		if hint, ok := normalize.ShortNameHint(name); ok {
			detail += fmt.Sprintf(" Use %q.", hint)
		}
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid port name", detail)
		return
	}
	if v.writable {
		if err := planPolicy.CheckInterface(name); err != nil {
			resp.Diagnostics.AddAttributeError(req.Path, refusalTitle(err, "Port"), err.Error())
		}
	}
}

// vlanValidator checks a VLAN ID against planPolicy: 1-4094.
func vlanValidator() validator.Int64 { return vlanIDValidator{} }

type vlanIDValidator struct{}

func (v vlanIDValidator) Description(context.Context) string {
	return fmt.Sprintf("a VLAN ID, %d-%d", normalize.MinVLAN, normalize.MaxVLAN)
}

func (v vlanIDValidator) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (v vlanIDValidator) ValidateInt64(_ context.Context, req validator.Int64Request, resp *validator.Int64Response) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if err := planPolicy.CheckVLAN(int(req.ConfigValue.ValueInt64())); err != nil {
		resp.Diagnostics.AddAttributeError(req.Path, refusalTitle(err, "VLAN"), err.Error())
	}
}

// vlanNameValidator enforces the YANG length 1..64 (which characters the
// switch allows in a name is not documented).
func vlanNameValidator() validator.String { return vlanNameLen{} }

type vlanNameLen struct{}

func (vlanNameLen) Description(context.Context) string {
	return fmt.Sprintf("%d to %d characters", fsmodel.VLANNameMinLength, fsmodel.VLANNameMaxLength)
}

func (v vlanNameLen) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (vlanNameLen) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	v := req.ConfigValue.ValueString()
	n := len([]rune(v))
	if n < fsmodel.VLANNameMinLength || n > fsmodel.VLANNameMaxLength {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid VLAN name",
			fmt.Sprintf("a VLAN name has %d to %d characters (bridge YANG); got %d.", fsmodel.VLANNameMinLength, fsmodel.VLANNameMaxLength, n))
		return
	}
	// The wire check compares leaf values after trimming XML whitespace, so
	// it refuses a name of only spaces; say so at plan time.
	if strings.Trim(v, " \t\r\n") == "" {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid VLAN name", "a VLAN name cannot consist only of spaces.")
	}
}

// checkPolicyInterface and checkPolicyVLAN repeat the policy check with the
// provider block's policy, its protections. Resources call them from
// ModifyPlan, so the error appears at plan time.
func checkPolicyInterface(pd *providerData, name string, diags *diag.Diagnostics, attr string) {
	if pd == nil {
		return
	}
	if err := pd.policy.CheckInterface(name); err != nil {
		diags.AddError(refusalTitle(err, "Port"), fmt.Sprintf("%s: %v", attr, err))
	}
}

// checkPolicyVLAN checks a VLAN the resource creates, renames or deletes:
// its entry.
func checkPolicyVLAN(pd *providerData, id int64, diags *diag.Diagnostics, attr string) {
	if pd == nil {
		return
	}
	if err := pd.policy.CheckVLAN(int(id)); err != nil {
		diags.AddError(refusalTitle(err, "VLAN"), fmt.Sprintf("%s: %v", attr, err))
	}
}

// checkPolicyVLANMember checks a VLAN a port is put into. A protected VLAN
// is its entry only: ports may still carry it.
func checkPolicyVLANMember(pd *providerData, id int64, diags *diag.Diagnostics, attr string) {
	if pd == nil {
		return
	}
	if err := pd.policy.CheckVLANMember(int(id)); err != nil {
		diags.AddError(refusalTitle(err, "VLAN"), fmt.Sprintf("%s: %v", attr, err))
	}
}

// stringList converts a Go slice to a types.List of strings (empty, not
// null, for an empty slice).
func stringList(ctx context.Context, ss []string, diags *diag.Diagnostics) types.List {
	if ss == nil {
		ss = []string{}
	}
	l, d := types.ListValueFrom(ctx, types.StringType, ss)
	diags.Append(d...)
	return l
}

// printableValidator refuses control characters and invalid UTF-8 at plan
// time. XML cannot carry most control characters; the edit builders would
// refuse them (or, for VLAN names, replace them), but only at apply time,
// after a session had already been opened.
func printableValidator() validator.String { return printable{} }

type printable struct{}

func (printable) Description(context.Context) string {
	return "printable text: no control characters (tab, newline, ...) and valid UTF-8"
}

func (v printable) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (printable) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	s := req.ConfigValue.ValueString()
	if !utf8.ValidString(s) {
		resp.Diagnostics.AddAttributeError(req.Path, "Invalid text", "The value is not valid UTF-8.")
		return
	}
	for i, r := range []rune(s) {
		if unicode.IsControl(r) {
			resp.Diagnostics.AddAttributeError(req.Path, "Invalid character",
				fmt.Sprintf("character %d is the control character U+%04X; descriptions and VLAN names must be printable text.", i+1, r))
			return
		}
	}
}

// maxDescriptionLength is the switch's limit for an interface description.
// The YANG has none, but the CLI says "Up to 255 characters" (description ?)
// and a NETCONF commit of 256 is refused with operation-failed "The length
// of description is up to 255". <edit-config> and <validate>
// accept longer ones, so without this check the error would only come at
// apply time, after locking and editing.
const maxDescriptionLength = 255

func descriptionLengthValidator() validator.String { return descriptionLength{} }

type descriptionLength struct{}

func (descriptionLength) Description(context.Context) string {
	return fmt.Sprintf("at most %d characters (the switch's limit)", maxDescriptionLength)
}

func (v descriptionLength) MarkdownDescription(ctx context.Context) string { return v.Description(ctx) }

func (descriptionLength) ValidateString(_ context.Context, req validator.StringRequest, resp *validator.StringResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	if n := utf8.RuneCountInString(req.ConfigValue.ValueString()); n > maxDescriptionLength {
		resp.Diagnostics.AddAttributeError(req.Path, "Description too long",
			fmt.Sprintf("the switch accepts descriptions of up to %d characters; this one has %d.", maxDescriptionLength, n))
	}
}
