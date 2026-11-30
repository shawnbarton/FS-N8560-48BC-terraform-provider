// Package sandbox decides what the provider may write, and enforces it in
// code.
//
// The Policy (NewProduction) lets the provider write any port and any VLAN,
// except what the operator lists as protected (protected_interfaces,
// protected_vlans). It also keeps the facts about the switch: an MTU of
// 64-9216, VLAN 1 never deleted, only access and trunk modes written, and
// every structural check of the XML.
//
// Everything that leaves the provider is checked twice: at plan time by the
// provider's validators (using CheckVLAN / CheckInterface), and again in the
// netconf package on the actual XML just before it is sent (using
// CheckEditConfig and CheckReadFilter on the bytes).
//
// A protected object is reported as ErrProtected, before any other problem,
// so the strongest refusal is the one the operator sees.
package sandbox

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

// Sentinel errors. Every error returned by this package wraps exactly one of
// them, so callers can use errors.Is.
var (
	// ErrNotAllowed: the XML has a shape, element, operation or value the
	// provider never sends (for example "replace", a delete on <interface>,
	// an mtu outside 64-9216, an unfiltered read). The message says which
	// and why.
	ErrNotAllowed = errors.New("not allowed by the provider's guard rails")
	// ErrProtected: the object is listed in protected_interfaces or
	// protected_vlans.
	ErrProtected = errors.New("protected by the provider configuration (protected_interfaces, protected_vlans)")
)

// MTUMin and MTUMax bound the MTU the provider writes on a port: the range of
// the CLI's "mtu num" in FS's N8560 CLI reference ("64 to 9216"). The YANG
// says only uint32.
const (
	MTUMin = 64
	MTUMax = 9216
)

// CheckMTU returns nil if v is an MTU the provider may write.
func CheckMTU(v int64) error {
	if v < MTUMin || v > MTUMax {
		return fmt.Errorf("MTU %d: %w: the switch's range is %d-%d (FS N8560 CLI reference)", v, ErrNotAllowed, MTUMin, MTUMax)
	}
	return nil
}

// allVLANSet is every VLAN ID, 1-4094: the complement of a trunk's allowed
// list is taken in it.
var allVLANSet = func() normalize.VLANSet {
	s, err := normalize.VLANRange(normalize.MinVLAN, normalize.MaxVLAN)
	if err != nil {
		panic("sandbox: " + err.Error())
	}
	return s
}()

// Policy is an immutable, validated write policy. Safe for concurrent use.
//
// The fields are set once by NewProduction and never changed afterwards, and
// every method that returns a slice returns a copy, which is what makes
// sharing one Policy between goroutines safe without a lock.
//
// A nil *Policy refuses everything (its Check methods return ErrNotAllowed),
// so a forgotten initialisation fails closed instead of crashing.
type Policy struct {
	protectedIfaces     []string // as configured, short names
	protectedIfaceKeys  []string // normalize.LooseInterfaceKey of each
	protectedVLANs      normalize.VLANSet
	protectedVLANRanges string
}

// errNoPolicy is returned by every check on a nil *Policy.
var errNoPolicy = fmt.Errorf("%w: no policy (nil *sandbox.Policy); nothing may be written or read", ErrNotAllowed)

// ProductionOptions are the operator's protections. Zero values protect
// nothing.
type ProductionOptions struct {
	// ProtectedInterfaces lists NETCONF short names ("TF0/5", "Vl100",
	// "Mg0") the provider never writes. A CLI spelling is an error, with a
	// hint: a protection that silently matched nothing would be worse.
	ProtectedInterfaces []string
	// ProtectedVLANs is a range expression ("1,100"): VLAN entries the
	// provider never creates, renames or deletes. Ports may still be put
	// into them or carry them; to keep a VLAN's ports as they are, protect
	// the ports.
	ProtectedVLANs string
}

// NewProduction returns the policy: no limit on ports or VLANs, except the
// protected ones. Its errors wrap ErrNotAllowed.
func NewProduction(opts ProductionOptions) (*Policy, error) {
	p := &Policy{}
	var v verdict
	seen := map[string]bool{}
	for _, name := range opts.ProtectedInterfaces {
		switch {
		case !normalize.IsShortInterfaceName(name):
			hint := ""
			if h, ok := normalize.ShortNameHint(name); ok {
				hint = fmt.Sprintf("; use %q", h)
			}
			v.add(fmt.Errorf("protected_interfaces: %q: %w: not a NETCONF short interface name%s", name, ErrNotAllowed, hint))
		case seen[name]:
			v.add(fmt.Errorf("protected_interfaces: %q is listed more than once: %w", name, ErrNotAllowed))
		default:
			seen[name] = true
			p.protectedIfaces = append(p.protectedIfaces, name)
			p.protectedIfaceKeys = append(p.protectedIfaceKeys, normalize.LooseInterfaceKey(name))
		}
	}
	if opts.ProtectedVLANs != "" {
		set, err := normalize.ParseVLANRanges(opts.ProtectedVLANs)
		if err != nil {
			v.add(fmt.Errorf("protected_vlans %q: %w: %v", opts.ProtectedVLANs, ErrNotAllowed, err))
		}
		p.protectedVLANs = set
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	p.protectedVLANRanges = p.protectedVLANs.String()
	return p, nil
}

// ProtectedInterfaces returns the protected ports and interfaces.
func (p *Policy) ProtectedInterfaces() []string {
	if p == nil {
		return nil
	}
	return slices.Clone(p.protectedIfaces)
}

// ProtectedVLANRanges returns the protected VLANs, in canonical range form
// ("" if none).
func (p *Policy) ProtectedVLANRanges() string {
	if p == nil {
		return ""
	}
	return p.protectedVLANRanges
}

// protectedMatch reports whether name refers to a protected interface, and
// which (see interfaceMatch).
func (p *Policy) protectedMatch(name string) (string, bool) {
	return interfaceMatch(name, p.protectedIfaces, p.protectedIfaceKeys)
}

// CheckVLAN returns nil if the provider may write VLAN id's ENTRY (create,
// rename, delete): any VLAN 1-4094 that is not protected (ErrProtected). A
// pvid or an allowed list is checked with CheckVLANMember.
func (p *Policy) CheckVLAN(id int) error {
	if p == nil {
		return errNoPolicy
	}
	if err := vlanInRange(id); err != nil {
		return err
	}
	if p.protectedVLANs.Contains(id) {
		return fmt.Errorf("VLAN %d: %w", id, ErrProtected)
	}
	return nil
}

// CheckVLANMember returns nil if a port may be put into VLAN id (a pvid or a
// member of an allowed list): any VLAN 1-4094, protected ones included (a
// protected VLAN is its entry, not its membership).
func (p *Policy) CheckVLANMember(id int) error {
	if p == nil {
		return errNoPolicy
	}
	return vlanInRange(id)
}

// CheckVLANDelete returns nil if VLAN id may be deleted: CheckVLAN, and never
// VLAN 1, the switch's default VLAN.
func (p *Policy) CheckVLANDelete(id int) error {
	if err := p.CheckVLAN(id); err != nil {
		return err
	}
	if id == 1 {
		return fmt.Errorf("VLAN 1: %w: it is the switch's default VLAN and is never deleted", ErrNotAllowed)
	}
	return nil
}

// vlanInRange returns nil for a VLAN ID in 1-4094.
func vlanInRange(id int) error {
	if id < normalize.MinVLAN || id > normalize.MaxVLAN {
		return fmt.Errorf("VLAN %d: %w: VLAN IDs are %d-%d", id, ErrNotAllowed, normalize.MinVLAN, normalize.MaxVLAN)
	}
	return nil
}

// CheckInterface returns nil if name may be written. A protected interface is
// ErrProtected, matched as generously as interfaceMatch can (so "tf0/5",
// " TF0/5" and "TFGigabitEthernet0/5" all name a protected TF0/5); anything
// that is not a NETCONF short name is ErrNotAllowed, with the hint from
// normalize.ShortNameHint ("use \"TF0/5\""); every other interface may be
// written.
func (p *Policy) CheckInterface(name string) error {
	if p == nil {
		return errNoPolicy
	}
	if prot, ok := p.protectedMatch(name); ok {
		if prot == name {
			return fmt.Errorf("interface %q: %w", name, ErrProtected)
		}
		return fmt.Errorf("interface %q: %w (it is a spelling of %q)", name, ErrProtected, prot)
	}
	if !normalize.IsShortInterfaceName(name) {
		hint := ""
		if h, ok := normalize.ShortNameHint(name); ok {
			hint = fmt.Sprintf("; use %q", h)
		}
		return fmt.Errorf("interface %q: %w: not a NETCONF short interface name (TF0/1-48, Hu0/49-56, Vl1-4094, Mg0-9, Nu0-9, Ag1-255)%s",
			name, ErrNotAllowed, hint)
	}
	return nil
}

// CheckVLANRanges parses a range expression (a value for an allowed VLAN
// list). An unparseable expression is ErrNotAllowed; the message names the
// field. Membership of any VLAN is allowed (CheckVLANMember), so nothing else
// is checked.
func (p *Policy) CheckVLANRanges(field, value string) error {
	if p == nil {
		return errNoPolicy
	}
	if _, err := normalize.ParseVLANRanges(value); err != nil {
		return fmt.Errorf("%s %q: %w: %v", field, value, ErrNotAllowed, err)
	}
	return nil
}

// interfaceMatch reports whether name refers to an entry of list, and which;
// keys[i] is normalize.LooseInterfaceKey(list[i]). It matches, in this order:
//
//   - exactly;
//   - by normalize.LooseInterfaceKey (case and whitespace folded, a leading
//     "interface" dropped), with and without invisible formatting
//     characters (Unicode category Cf: zero-width space, byte order mark,
//     soft hyphen, …);
//   - through normalize.ShortNameHint, which turns CLI spellings and their
//     abbreviations ("TFGig 0/5", "int TF0/5") into short names.
//
// Matching more is the safe direction: a false match refuses a name that the
// provider would otherwise have written under another spelling.
func interfaceMatch(name string, list, keys []string) (string, bool) {
	for _, d := range list {
		if name == d {
			return d, true
		}
	}
	visible := stripInvisible(name)
	folded := []string{normalize.LooseInterfaceKey(name), normalize.LooseInterfaceKey(visible)}
	for i, d := range list {
		if slices.Contains(folded, keys[i]) {
			return d, true
		}
	}
	if hint, ok := normalize.ShortNameHint(visible); ok {
		for _, d := range list {
			if hint == d {
				return d, true
			}
		}
	}
	return "", false
}

// stripInvisible removes invisible formatting characters (Unicode category
// Cf), which copy and paste can slip into a name without anyone noticing.
func stripInvisible(s string) string {
	// strings.Map drops every rune for which the function returns -1.
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// verdict collects problems while something is checked, so the most
// important one can be reported: a protected object beats everything else.
// Within each kind the first problem found wins. The zero value is ready to
// use.
type verdict struct {
	protected, other error
}

// add records err (nil is ignored).
func (v *verdict) add(err error) {
	switch {
	case err == nil:
	case errors.Is(err, ErrProtected):
		if v.protected == nil {
			v.protected = err
		}
	default:
		if v.other == nil {
			v.other = err
		}
	}
}

// err returns the most important problem recorded, or nil.
func (v *verdict) err() error {
	if v.protected != nil {
		return v.protected
	}
	return v.other
}
