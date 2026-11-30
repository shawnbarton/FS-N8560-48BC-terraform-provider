package sandbox

// XML inspection of what is about to be sent. The netconf package calls these
// on the exact bytes of every <edit-config> <config> body and every subtree
// filter, immediately before sending: the second of the two checks, after
// the provider's plan-time validators.
//
// Both checks are ALLOWLISTS: anything not explicitly allowed is refused with
// ErrNotAllowed. On top of the allowlist, CheckEditConfig runs an independent
// PROTECTION SCAN over the whole document first, so the operator's
// protections hold even if the allowlist is ever loosened by mistake.
//
// Parsing rules for both:
//   - Use encoding/xml with namespace resolution; compare (namespace URI,
//     local name), never prefixes.
//   - A directive (<!DOCTYPE>, <!ENTITY>), a processing instruction, or
//     non-whitespace text directly inside a container element is
//     ErrNotAllowed. Comments are ignored.
//   - Malformed XML is ErrNotAllowed.
//   - Leaf values are compared after trimming surrounding whitespace, except
//     interface names, which must match exactly (an untrimmed " TF0/5" is
//     not the port TF0/5 and is refused), and add-vlan and
//     rmv-vlan, which must be written exactly as normalize.VLANSet renders
//     them (no whitespace at all; see editAllowVLAN).
//
// Two clarifications of "comments are ignored" (the strict reading, see
// leafText): comments between elements are ignored, but a comment or CDATA
// section INSIDE a leaf value is refused, because it splits the value and a
// server might read only the first piece. And "trimming" means XML
// whitespace only (space, tab, CR, LF), not Unicode spaces; a VLAN list
// value with a Unicode space (U+00A0, U+2028, ...) is refused.
//
// "Malformed XML" includes what encoding/xml accepts but the XML
// specifications forbid, because parsers then disagree about what the
// document means (see checkAttributes): an attribute given twice (including
// a namespace declaration), a declaration of the reserved prefixes xml or
// xmlns, a prefix bound to a reserved namespace, to "" or to the name
// "xmlns", a namespace declaration of a prefix named "operation" and, in
// the raw bytes (see checkRawToken), attributes not separated by
// whitespace and character references to surrogates (&#xD800;).

import (
	"encoding/xml"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

// Namespaces, duplicated from fsmodel so that this package, which checks
// what fsmodel builds, does not depend on it. The two copies must stay
// equal.
const (
	nsInterfaces = "urn:fs:params:xml:ns:yang:interfaces"
	nsBridge     = "urn:fs:params:xml:ns:yang:bridge"
	nsNetconf    = "urn:ietf:params:xml:ns:netconf:base:1.0"
	nsMonitoring = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
)

// NETCONF operation attribute values (RFC 6241 section 7.2) that the allowlist
// accepts somewhere. "replace" and "create" are never accepted.
const (
	opMerge  = "merge"
	opDelete = "delete"
	opRemove = "remove"
)

// VLAN name length limits from the bridge YANG (length "1..64"), counted in
// characters, not bytes.
const (
	vlanNameMinChars = 1
	vlanNameMaxChars = 64
)

// CheckEditConfig checks the body of an <edit-config> <config> element (its
// inner XML: one or more top-level elements). It returns nil only if every
// part of the edit is something the provider is allowed to write.
//
// PROTECTION SCAN (runs first, over every element regardless of position;
// see protectscan.go):
//   - any interface name (the key of an interface, aggregate port or member
//     entry, and every leaf that refers to an interface) that matches a
//     protected interface, exactly or by normalize.LooseInterfaceKey ->
//     ErrProtected (VLAN names are not interface names and are not scanned)
//   - any VLAN entry key (<id> under <entry>) that is a protected VLAN ->
//     ErrProtected; ports may still carry a protected VLAN
//   - any ap-number that names a protected aggregate port -> ErrProtected
//   - any element with local name "statistics" -> ErrNotAllowed (writing it
//     clears the interface's counters)
//
// ALLOWLIST (structure; anything else is ErrNotAllowed):
//
//	if:interfaces                      no operation attribute
//	  if:interface                     no operation attribute; exactly one if:name
//	    if:name                        key; text must pass CheckInterface (exact)
//	    if:description                 op: none|merge|remove|delete; any text
//	    if:enable                      op: none|merge; text "true" or "false"
//	    if:mtu                         op: none|merge; integer that passes CheckMTU
//	                                   (64-9216; never removed)
//	    br:swport                      op: none|merge; mode 2 only together with
//	                                   a pvid value and allow-vlan, and allow-vlan
//	                                   only together with mode 2
//	      br:mode                      op: none|merge|remove (empty); value 1 or 2;
//	                                   any other value refused
//	      br:pvid                      op: none|merge|remove (empty); value passes CheckVLANMember
//	      br:allow-vlan                op: none|merge; exactly one add-vlan, then one
//	                                   rmv-vlan; or add-vlan 1-4094 alone
//	        br:add-vlan                op: none|merge; CheckVLANRanges; canonical
//	        br:rmv-vlan                op: none|merge; exactly the complement of add-vlan
//	                                   in 1-4094; canonical
//	br:bridge                          no operation attribute
//	  br:vlan                          no operation attribute
//	    br:entry                       op: none|merge|delete|remove; exactly one br:id
//	      br:id                        key; integer that passes CheckVLAN (and
//	                                   CheckVLANDelete under a delete or remove)
//	      br:name                      op: none|merge; length 1..64 (characters,
//	                                   not bytes); not allowed under a delete/remove entry
//	oc-if:interfaces                   port speed only (speed.go):
//	  oc-if:interface                  name, then ethernet/config/port-speed,
//	                                   nothing else; an SFP28 port: merge only,
//	                                   SPEED_1GB, SPEED_10GB or SPEED_25GB, and
//	                                   every group of four touched is written
//	                                   whole, one value, all four writable; a
//	                                   100G port: SPEED_40GB or SPEED_100GB, or
//	                                   removed
//	ap:aggregateports                  link aggregation (aggregate.go): groups,
//	                                   members and the global method; never a
//	                                   status leaf
//	if:interface + lacp:lacp           the lacp augment alone in its entry, on a
//	                                   member port (CheckAggregateMember):
//	                                   short-timeout merged or removed
//	oc-lacp:lacp                       config/system-priority, and a member's
//	                                   interfaces/interface/config/system-priority;
//	                                   never state, never aggregate-id
//
// (if: = NSInterfaces, br: = NSBridge, oc-if: = OpenConfig interfaces.) In
// particular, all of these are refused:
//   - remove or delete on if:mtu (what removing it does on the switch is not
//     known; a restore writes the recorded value instead), an MTU outside
//     64-9216, if:statistics, any other if:* leaf
//   - any element from another module (augments: OSPF, LLDP, QoS, ...)
//   - br:hybrid-vlan, br:only-vlan, flow-type leaves
//   - delete on mode or pvid, and remove with a value (an empty remove
//     returns the port to the switch's defaults)
//   - any operation on if:interfaces, if:interface, br:bridge, br:vlan
//   - operation "replace" (FSOS treats it as merge) or "create"
//   - an "operation" attribute in any namespace other than NSNetconf, or
//     without a namespace (ambiguous)
//   - any other attribute on any element (except namespace declarations)
//   - an empty body, or a top-level element other than if:interfaces /
//     br:bridge / oc-if:interfaces / ap:aggregateports / oc-lacp:lacp
//   - any other OpenConfig element or module; a speed write on part of a
//     group, on a group with a protected port, or with two values in one
//     group
//
// Details of the implementation, all in the strict direction:
//   - The protection scan covers every leaf that holds an interface name in
//     the modules the switch loads, not only the keys named above: for
//     example the MAC table's interface-name, OpenConfig's aggregate-id and
//     interface references (the lists are in protectscan.go). It reads IDs
//     generously ("+010" is 10), and checks every piece of a value split by
//     a comment or CDATA section as well as the whole.
//   - A list key (if:name, br:id) must be the first child of its list
//     entry (RFC 7950 section 7.8.5) and carries no operation attribute.
//   - Containers and leaves other than the leaf-lists add-vlan/rmv-vlan
//     may appear at most once in their parent.
//   - Integer values (id, pvid, mtu) must be canonical decimals: no sign, no
//     leading zeros. mode must be exactly "1" (or "2") after trimming.
//   - An explicit operation="none" is refused: "none" is a
//     default-operation value, not an operation (RFC 6241 section 7.2).
//   - Descriptions and VLAN names must be printable: no control character
//     (tab, CR, LF, DEL, C1 such as U+0085), as the provider's plan-time
//     validator already requires. See printableText for why.
//   - add-vlan and rmv-vlan values may not contain Unicode spaces such as
//     U+00A0 (CheckVLANRanges would trim them; the switch might not), nor,
//     being canonical, any other whitespace.
//   - A VLAN name's length must be in range both trimmed and untrimmed: a
//     name of only whitespace is empty (values are compared after
//     trimming), and the untrimmed value, which the switch stores, may not
//     exceed 64 characters.
func (p *Policy) CheckEditConfig(config []byte) error {
	if p == nil {
		return errNoPolicy
	}
	if len(config) > maxDocumentBytes {
		return fmt.Errorf("%w: the edit is %d bytes, more than the %d-byte limit", ErrNotAllowed, len(config), maxDocumentBytes)
	}
	if isXMLSpace(string(config)) {
		return fmt.Errorf("%w: the edit is empty", ErrNotAllowed)
	}
	// 1. The protection scan, on the raw bytes, before anything else.
	if err := p.protectionScan(config); err != nil {
		return fmt.Errorf("edit-config: %w", err)
	}
	// 2. The allowlist.
	roots, err := parseDocument(config)
	if err != nil {
		return fmt.Errorf("edit-config: %w", err)
	}
	if err := p.speedProtectionPass(roots); err != nil {
		return fmt.Errorf("edit-config: %w", err)
	}
	var speeds speedEdits       // every port-speed in the edit, for the group rule (speed.go)
	aggs := newAggregateEdits() // every aggregation entry in the edit (aggregate.go)
	for _, n := range roots {
		where := childPath("", n)
		switch {
		case n.is(nsInterfaces, "interfaces"):
			err = p.editInterfaces(n, where)
		case n.is(nsBridge, "bridge"):
			err = p.editBridge(n, where)
		case n.is(nsOCInterfaces, "interfaces"):
			err = p.editOCInterfaces(n, where, &speeds)
		case n.is(nsAggregatePorts, "aggregateports"):
			err = p.editAggregatePorts(n, where, aggs) // aggregate.go
		case n.is(nsOCLACP, "lacp"):
			err = p.editOCLACP(n, where, aggs) // aggregate.go
		default:
			err = notAllowed(where, "top-level element %s: an edit may only contain <interfaces> (namespace %q or, for port speed only, %q), <bridge> (namespace %q), "+
				"and for link aggregation <aggregateports> (namespace %q) and <lacp> (namespace %q)",
				describe(n), nsInterfaces, nsOCInterfaces, nsBridge, nsAggregatePorts, nsOCLACP)
		}
		if err != nil {
			return fmt.Errorf("edit-config: %w", err)
		}
	}
	if err := p.checkSpeedGroups(&speeds); err != nil {
		return fmt.Errorf("edit-config: %w", err)
	}
	return nil
}

// editOp checks n's attributes for an edit and returns its NETCONF
// operation: "" if it has none, otherwise one of allowed. Every attribute
// other than one operation attribute in the NETCONF namespace is refused.
func editOp(n *xnode, where string, allowed ...string) (string, error) {
	op, err := opAttr(n, where)
	if err != nil || op == "" {
		return "", err
	}
	if slices.Contains(allowed, op) {
		return op, nil
	}
	if len(allowed) == 0 {
		return "", notAllowed(where, "operation %q on %s: the provider never sends an operation on this element", op, describe(n))
	}
	return "", notAllowed(where, "operation %q on %s is not allowed (allowed: %s, or none)", op, describe(n), strings.Join(allowed, ", "))
}

// opAttr validates n's attributes and returns the value of its NETCONF
// operation attribute, or "" if there is none. "replace", "create" and any
// value that is not a NETCONF operation are refused here, wherever they
// appear.
func opAttr(n *xnode, where string) (string, error) {
	op, found := "", false
	for _, a := range n.attrs {
		switch {
		case a.Name.Local == "operation" && a.Name.Space == nsNetconf:
			// encoding/xml does not reject duplicate attributes, and two
			// prefixes can name the same namespace, so count them.
			if found {
				return "", notAllowed(where, "more than one operation attribute on %s", describe(n))
			}
			op, found = a.Value, true
		case a.Name.Local == "operation" && a.Name.Space == "":
			return "", notAllowed(where, "an \"operation\" attribute without a namespace on %s is ambiguous; it must be in the NETCONF namespace %q", describe(n), nsNetconf)
		case a.Name.Local == "operation":
			return "", notAllowed(where, "an \"operation\" attribute in namespace %q on %s; only the NETCONF namespace %q is accepted", a.Name.Space, describe(n), nsNetconf)
		default:
			return "", notAllowed(where, "attribute %s on %s is not allowed (only the NETCONF operation attribute and namespace declarations are)", describeName(a.Name), describe(n))
		}
	}
	if !found {
		return "", nil
	}
	switch op {
	case opMerge, opDelete, opRemove:
		return op, nil
	case "replace":
		return "", notAllowed(where, "operation \"replace\" is never sent: FSOS documents it as silently treated as merge")
	case "create":
		return "", notAllowed(where, "operation \"create\" is never sent")
	default:
		return "", notAllowed(where, "%q is not a NETCONF operation the provider sends (merge, delete, remove)", op)
	}
}

// editInterfaces checks if:interfaces and the interfaces in it.
func (p *Policy) editInterfaces(n *xnode, where string) error {
	if _, err := editOp(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	for _, c := range n.children {
		cw := childPath(where, c)
		if !c.is(nsInterfaces, "interface") {
			return notAllowed(cw, "unexpected element %s; <interfaces> may only contain <interface>", describe(c))
		}
		if err := p.editInterface(c, cw); err != nil {
			return err
		}
	}
	return nil
}

// editInterface checks one if:interface list entry.
func (p *Policy) editInterface(n *xnode, where string) error {
	if _, err := editOp(n, where); err != nil {
		return fmt.Errorf("%w (an interface can never be created or deleted by the provider)", err)
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	key, err := listKey(n, where, nsInterfaces, "name")
	if err != nil {
		return err
	}
	kw := childPath(where, key)
	if _, err := editOp(key, kw); err != nil {
		return err
	}
	name, err := leafText(key, kw)
	if err != nil {
		return err
	}
	// The lacp augment is written in an entry of its own, and only on a
	// port that may be an aggregate port's member. Every other entry needs
	// CheckInterface.
	lacpOnly := len(n.children) == 2 && n.children[1].is(nsLACP, "lacp")
	if lacpOnly {
		if err := p.CheckAggregateMember(name); err != nil {
			return fmt.Errorf("%s: %w", kw, err)
		}
		where = fmt.Sprintf("%s[name=%q]", where, name)
		return editInterfaceLACP(n.children[1], childPath(where, n.children[1]))
	}
	if err := p.CheckInterface(name); err != nil {
		return fmt.Errorf("%s: %w", kw, err)
	}

	where = fmt.Sprintf("%s[name=%q]", where, name)
	seen := map[xml.Name]bool{}
	for _, c := range n.children[1:] { // children[0] is the key
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsInterfaces, "description"):
			if _, err := editOp(c, cw, opMerge, opRemove, opDelete); err != nil {
				return err
			}
			v, err := leafText(c, cw)
			if err != nil {
				return err
			}
			if err := printableText(c, cw, v); err != nil { // any printable text
				return err
			}
		case c.is(nsInterfaces, "enable"):
			if _, err := editOp(c, cw, opMerge); err != nil {
				return err
			}
			v, err := leafText(c, cw)
			if err != nil {
				return err
			}
			if v = trimXMLSpace(v); v != "true" && v != "false" {
				return notAllowed(cw, "enable must be \"true\" or \"false\", not %q", abbreviate(v))
			}
		case c.is(nsBridge, "swport"):
			if err := p.editSwport(c, cw); err != nil {
				return err
			}
		case c.is(nsInterfaces, "mtu"):
			if _, err := editOp(c, cw, opMerge); err != nil {
				return err
			}
			v, err := leafText(c, cw)
			if err != nil {
				return err
			}
			mtu, ok := parseCanonicalUint(trimXMLSpace(v))
			if !ok {
				return notAllowed(cw, "mtu %q is not written as a plain decimal number", abbreviate(v))
			}
			if err := CheckMTU(int64(mtu)); err != nil {
				return fmt.Errorf("%s: %w", cw, err)
			}
		case c.name.Local == "statistics":
			// The protection scan has already refused this; repeated so the
			// allowlist is correct on its own.
			return fmt.Errorf("%s: %w: writing an interface's statistics clears its counters", cw, ErrNotAllowed)
		case c.is(nsLACP, "lacp"):
			return notAllowed(cw, "the lacp augment is written alone in its interface entry, the way the provider builds it")
		default:
			return notAllowed(cw, "%s is not something the provider writes on an interface (description, enable, mtu and the bridge swport container only)", describe(c))
		}
	}
	return nil
}

// editSwport checks br:swport (the bridge augment of an interface).
func (p *Policy) editSwport(n *xnode, where string) error {
	if _, err := editOp(n, where, opMerge); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	seen := map[xml.Name]bool{}
	// What this swport writes, for the trunk rules after the loop: the
	// values of mode and pvid ("" if not written, or removed), and the
	// allowed list's path ("" if none).
	var mode, pvid, list string
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsBridge, "mode"):
			v, removed, err := swportLeaf(c, cw)
			if err != nil {
				return err
			}
			if removed {
				break // back to the default, 1 (access)
			}
			switch v {
			case "1": // access
			case "2": // trunk: only with its native VLAN and allowed list, below
			default:
				return notAllowed(cw, "swport mode %q: only 1 (access) and 2 (trunk) are written; other modes are read-only", abbreviate(v))
			}
			mode = v
		case c.is(nsBridge, "pvid"):
			v, removed, err := swportLeaf(c, cw)
			if err != nil {
				return err
			}
			if removed {
				break // back to the switch's default (VLAN 1)
			}
			id, ok := parseCanonicalUint(v)
			if !ok {
				return notAllowed(cw, "pvid %q is not a VLAN ID written as a plain decimal number", abbreviate(v))
			}
			if err := p.CheckVLANMember(id); err != nil {
				return fmt.Errorf("%s: %w", cw, err)
			}
			pvid = v
		case c.is(nsBridge, "allow-vlan"):
			if err := p.editAllowVLAN(c, cw); err != nil {
				return err
			}
			list = cw
		case c.is(nsBridge, "hybrid-vlan"):
			return notAllowed(cw, "hybrid VLAN lists are not managed by the provider")
		case c.is(nsBridge, "only-vlan"):
			return notAllowed(cw, "only-vlan needs the feature trunk-only-vlan, which this switch does not advertise")
		default:
			return notAllowed(cw, "%s is not something the provider writes in swport (mode, pvid and allow-vlan only)", describe(c))
		}
	}
	// A trunk is written whole, in one edit: mode 2, its native VLAN and its
	// allowed list. A trunk carries every VLAN by default on this switch, and
	// the switch takes a list only on a trunk; so neither is ever written
	// without the other.
	switch {
	case mode == "2" && list == "":
		return notAllowed(where, "swport mode 2 (trunk) without its allowed list (allow-vlan) in the same edit: a trunk carries every VLAN by default on this switch, including VLAN 1")
	case mode == "2" && pvid == "":
		return notAllowed(where, "swport mode 2 (trunk) without its native VLAN (pvid) in the same edit: the port could keep VLAN 1 as its native VLAN")
	case list != "" && mode != "2":
		return notAllowed(list, "an allowed list (allow-vlan) is written only together with mode 2 (trunk) and pvid in the same swport")
	}
	return nil
}

// swportLeaf checks the operation of swport/mode or swport/pvid. It returns
// the trimmed value, or removed = true for an empty
// <mode|pvid nc:operation="remove"/>: that is how a port returns to the
// switch's defaults (access mode, pvid 1) when its switchport resource is
// destroyed. Such a remove names no VLAN. "delete" is refused (the provider
// never sends it), and so is a remove that carries a value.
func swportLeaf(n *xnode, where string) (value string, removed bool, err error) {
	op, err := opAttr(n, where)
	if err != nil {
		return "", false, err
	}
	switch op {
	case opRemove:
		v, err := leafText(n, where)
		if err != nil {
			return "", false, err
		}
		if trimXMLSpace(v) != "" {
			return "", false, notAllowed(where, "operation \"remove\" on swport %s must not carry a value", n.name.Local)
		}
		return "", true, nil
	case opDelete:
		return "", false, notAllowed(where, "operation \"delete\" on swport %s is not used: a port returns to the switch's defaults with \"remove\"", n.name.Local)
	}
	if _, err := editOp(n, where, opMerge); err != nil {
		return "", false, err
	}
	v, err := leafText(n, where)
	return trimXMLSpace(v), false, err
}

// editAllowVLAN checks br:allow-vlan. It must be exactly one add-vlan, a
// non-empty set of VLANs, followed by one rmv-vlan, its exact complement in
// 1-4094; both written canonically (as normalize.VLANSet renders them,
// "100-102" and "1-99,103-4094"), so the switch cannot read them
// differently. The switch reports a trunk's list in exactly this form, so
// writing it states the whole list, whatever add-vlan and rmv-vlan mean in a
// NETCONF merge. The one other shape is a trunk for every VLAN: add-vlan
// 1-4094 alone.
func (p *Policy) editAllowVLAN(n *xnode, where string) error {
	if _, err := editOp(n, where, opMerge); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	var vals []string // the trimmed values, in document order
	for _, c := range n.children {
		cw := childPath(where, c)
		switch {
		case c.is(nsBridge, "add-vlan"), c.is(nsBridge, "rmv-vlan"):
			if _, err := editOp(c, cw, opMerge); err != nil {
				return err
			}
			v, err := leafText(c, cw)
			if err != nil {
				return err
			}
			// ParseVLANRanges trims Unicode spaces too (strings.TrimSpace);
			// on the wire only XML whitespace may be trimmed.
			if r, ok := firstNonXMLSpace(v); ok {
				return notAllowed(cw, "%s %q contains the space character U+%04X; only XML whitespace (space, tab, CR, LF) is trimmed from a value, and the switch may read other spaces differently",
					c.name.Local, abbreviate(v), r)
			}
			if c.is(nsBridge, "add-vlan") {
				if err := p.CheckVLANRanges(c.name.Local, v); err != nil {
					return fmt.Errorf("%s: %w", cw, err)
				}
			}
			vals = append(vals, v) // untrimmed: compared with the canonical form
		case c.is(nsBridge, "only-vlan"):
			return notAllowed(cw, "only-vlan needs the feature trunk-only-vlan, which this switch does not advertise")
		default:
			return notAllowed(cw, "%s is not something the provider writes in allow-vlan (add-vlan and rmv-vlan only)", describe(c))
		}
	}
	if len(n.children) == 1 && n.children[0].is(nsBridge, "add-vlan") {
		// A trunk for every VLAN: add-vlan 1-4094 alone, as the switch
		// stores a default trunk (its complement would be empty).
		if vals[0] != allVLANSet.String() {
			return notAllowed(childPath(where, n.children[0]), "a single add-vlan is written only for every VLAN (%q); any other list is written with its complement as rmv-vlan",
				allVLANSet.String())
		}
		return nil
	}
	if len(n.children) != 2 || !n.children[0].is(nsBridge, "add-vlan") || !n.children[1].is(nsBridge, "rmv-vlan") {
		return notAllowed(where, "allow-vlan must be exactly one add-vlan followed by one rmv-vlan, its complement in 1-4094")
	}
	add, err := normalize.ParseVLANRanges(vals[0])
	if err != nil { // CheckVLANRanges parsed it already; defensive
		return notAllowed(where, "add-vlan %q: %v", abbreviate(vals[0]), err)
	}
	rmv, err := normalize.ParseVLANRanges(vals[1])
	if err != nil {
		return notAllowed(childPath(where, n.children[1]), "rmv-vlan %q: %v", abbreviate(vals[1]), err)
	}
	if add.String() != vals[0] {
		return notAllowed(childPath(where, n.children[0]), "add-vlan %q is not written canonically (%q)", abbreviate(vals[0]), add.String())
	}
	if rmv.String() != vals[1] {
		return notAllowed(childPath(where, n.children[1]), "rmv-vlan %q is not written canonically (%q)", abbreviate(vals[1]), rmv.String())
	}
	if want := allVLANSet.Subtract(add); !rmv.Equal(want) {
		return notAllowed(childPath(where, n.children[1]), "rmv-vlan %q is not the complement of add-vlan %q in 1-4094 (%q)", abbreviate(vals[1]), vals[0], abbreviate(want.String()))
	}
	return nil
}

// editBridge checks br:bridge and br:vlan.
func (p *Policy) editBridge(n *xnode, where string) error {
	if _, err := editOp(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	seen := map[xml.Name]bool{}
	for _, vlan := range n.children {
		vw := childPath(where, vlan)
		if !vlan.is(nsBridge, "vlan") {
			return notAllowed(vw, "unexpected element %s; <bridge> may only contain <vlan>", describe(vlan))
		}
		if err := noDuplicate(seen, vlan, vw); err != nil {
			return err
		}
		if _, err := editOp(vlan, vw); err != nil {
			return err
		}
		if err := containerText(vlan, vw); err != nil {
			return err
		}
		for _, entry := range vlan.children {
			ew := childPath(vw, entry)
			if !entry.is(nsBridge, "entry") {
				return notAllowed(ew, "unexpected element %s; <vlan> may only contain <entry>", describe(entry))
			}
			if err := p.editEntry(entry, ew); err != nil {
				return err
			}
		}
	}
	return nil
}

// editEntry checks one br:entry (a VLAN).
func (p *Policy) editEntry(n *xnode, where string) error {
	op, err := editOp(n, where, opMerge, opDelete, opRemove)
	if err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	key, err := listKey(n, where, nsBridge, "id")
	if err != nil {
		return err
	}
	kw := childPath(where, key)
	if _, err := editOp(key, kw); err != nil {
		return err
	}
	v, err := leafText(key, kw)
	if err != nil {
		return err
	}
	id, ok := parseCanonicalUint(trimXMLSpace(v))
	if !ok {
		return notAllowed(kw, "VLAN id %q is not written as a plain decimal number", abbreviate(v))
	}
	if err := p.CheckVLAN(id); err != nil {
		return fmt.Errorf("%s: %w", kw, err)
	}
	if op == opDelete || op == opRemove {
		if err := p.CheckVLANDelete(id); err != nil {
			return fmt.Errorf("%s: %w", kw, err)
		}
	}

	where = fmt.Sprintf("%s[id=%d]", where, id)
	seen := map[xml.Name]bool{}
	for _, c := range n.children[1:] { // children[0] is the key
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		if !c.is(nsBridge, "name") {
			return notAllowed(cw, "%s is not something the provider writes on a VLAN (name only)", describe(c))
		}
		if op == opDelete || op == opRemove {
			return notAllowed(cw, "a <name> inside an entry with operation %q", op)
		}
		if _, err := editOp(c, cw, opMerge); err != nil {
			return err
		}
		name, err := leafText(c, cw)
		if err != nil {
			return err
		}
		if err := printableText(c, cw, name); err != nil {
			return err
		}
		// Both readings must be in range: values are compared after
		// trimming (see the top of this file), so a name of only
		// whitespace is empty; and the switch stores the untrimmed value,
		// so that is what must fit in 64 characters.
		l := utf8.RuneCountInString(name)
		if l > 0 && isXMLSpace(name) {
			return notAllowed(cw, "a VLAN name has %d to %d characters (bridge YANG), not counting surrounding whitespace; this one is only whitespace", vlanNameMinChars, vlanNameMaxChars)
		}
		if l < vlanNameMinChars || l > vlanNameMaxChars {
			return notAllowed(cw, "a VLAN name has %d to %d characters (bridge YANG); this one has %d", vlanNameMinChars, vlanNameMaxChars, l)
		}
	}
	return nil
}

// listKey returns the key leaf of a list entry, which must occur exactly
// once and be the entry's first child (RFC 7950 section 7.8.5).
func listKey(n *xnode, where, space, local string) (*xnode, error) {
	count := 0
	for _, c := range n.children {
		if c.is(space, local) {
			count++
		}
	}
	if count != 1 {
		return nil, notAllowed(where, "%s must contain exactly one <%s> key, found %d", describe(n), local, count)
	}
	if !n.children[0].is(space, local) {
		return nil, notAllowed(where, "the <%s> key must be the first child of %s (RFC 7950 §7.8.5)", local, describe(n))
	}
	return n.children[0], nil
}

// printableText refuses a free-text value (a description or a VLAN name)
// that contains a control character: C0 (including tab, CR and LF), DEL or
// C1 (including U+0085, next line). The provider refuses them at plan time
// (the provider package's printableValidator), so this only ever fires on
// XML the provider did not build. It matters because nothing proves FSOS
// does not turn a NETCONF edit into CLI lines behind the scenes; if it did, a
// newline in a description would start another command ("interface
// TFGigabitEthernet 0/5", then "shutdown"), a write to a protected port that
// no structural check here could see.
func printableText(n *xnode, where, v string) error {
	for _, r := range v {
		// unicode.IsControl is true for exactly C0, DEL and C1.
		if unicode.IsControl(r) {
			return notAllowed(where, "the value of %s contains the control character U+%04X; descriptions and VLAN names must be printable text (no tab, newline or other control characters)",
				describe(n), r)
		}
	}
	return nil
}

// firstNonXMLSpace returns the first character of s that Unicode counts as
// a space but XML does not, such as U+00A0 (no-break space), U+0085 (next
// line), U+2028 (line separator) or U+3000 (ideographic space).
func firstNonXMLSpace(s string) (rune, bool) {
	for _, r := range s {
		if unicode.IsSpace(r) && !strings.ContainsRune(xmlSpace, r) {
			return r, true
		}
	}
	return 0, false
}

// parseCanonicalUint parses s as an unsigned integer written in canonical
// form: ASCII digits only, no sign, no leading zero (except "0"), at most
// nine digits. Anything else is refused rather than interpreted.
func parseCanonicalUint(s string) (int, bool) {
	if s == "" || len(s) > 9 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

// CheckReadFilter checks the body of a subtree filter (the inner XML of
// <filter type="subtree">) used with <get-config> or <get>. Every read names
// exactly the leaves it needs; never a whole interface, never a whole
// container. Allowlist (if:/br: as above, ncm: = NSMonitoring):
//
//	if:interfaces                must have at least one child
//	  if:interface               must contain at least one SELECTION node (an
//	                             empty element) other than a content-match
//	                             name; a filter like <interface><name>TF0/5</name></interface>
//	                             (content match only) would return the WHOLE
//	                             interface with all ~15 augments and is refused
//	    if:name                  empty (selection) or text (content match)
//	    if:description, if:enable, if:mtu   empty only
//	    br:swport                empty (whole container), or with empty children
//	                             from {mode, pvid, allow-vlan}
//	    lacp:lacp                empty (the lacp augment)
//	br:bridge                    must have a br:vlan child
//	  br:vlan                    must have at least one br:entry child (so
//	                             <bridge><vlan/></bridge>, every VLAN with all
//	                             its configuration, is refused)
//	    br:entry                 must contain at least one selection node
//	      br:id                  empty or integer text (content match)
//	      br:name                empty only
//	ncm:netconf-state            must have at least one child
//	  ncm:sessions, ncm:datastores   empty only
//	oc-if:interfaces             port speed only (speed.go)
//	  oc-if:interface            name, and exactly ethernet/config/port-speed
//	                             (empty); never state
//	ap:aggregateports            groups' and members' settings, every name, the
//	                             global method (aggregate.go)
//	oc-lacp:lacp                 config/system-priority, and members'
//	                             config/system-priority; never state
//
// Anything else (other namespaces, other leaves, attributes, an empty filter,
// a filter that is only whitespace) is ErrNotAllowed. Names and IDs are not
// checked against the protections: reading is not touching.
//
// Details of the implementation:
//   - "Empty" means no content at all: <description/> or
//     <description></description>. Whitespace or a comment inside a
//     selection node is refused, because a server could take
//     "<description> </description>" as a content match, which would make
//     it return the whole interface. The same applies to a <swport> with
//     no child elements.
//   - A content-match name is used exactly as written (never trimmed). A
//     content-match id is trimmed and must be a canonical decimal; an id
//     that is only whitespace is refused (a server might take it as a
//     selection node that matches every VLAN).
//   - A key, a selection node or swport may appear at most once per list
//     entry; sibling list entries may repeat.
func (p *Policy) CheckReadFilter(filter []byte) error {
	if p == nil {
		return errNoPolicy
	}
	if isXMLSpace(string(filter)) {
		return fmt.Errorf("%w: an empty filter selects everything; unfiltered reads are never sent", ErrNotAllowed)
	}
	roots, err := parseDocument(filter)
	if err != nil {
		return fmt.Errorf("read filter: %w", err)
	}
	var r reader
	for _, n := range roots {
		where := childPath("", n)
		switch {
		case n.is(nsInterfaces, "interfaces"):
			err = r.interfaces(n, where)
		case n.is(nsBridge, "bridge"):
			err = r.bridge(n, where)
		case n.is(nsMonitoring, "netconf-state"):
			err = r.netconfState(n, where)
		case n.is(nsOCInterfaces, "interfaces"):
			err = r.ocInterfaces(n, where)
		case n.is(nsAggregatePorts, "aggregateports"):
			err = r.aggregatePorts(n, where) // aggregate.go
		case n.is(nsOCLACP, "lacp"):
			err = r.ocLACP(n, where) // aggregate.go
		default:
			err = notAllowed(where, "top-level element %s: a read filter may only select <interfaces> (FS, or OpenConfig for port speed), <bridge>, <netconf-state>, "+
				"and for link aggregation <aggregateports> and OpenConfig <lacp>", describe(n))
		}
		if err != nil {
			return fmt.Errorf("read filter: %w", err)
		}
	}
	return nil
}

// reader groups the read-filter checks. It holds nothing: a read filter is
// checked for its shape only.
type reader struct{}

// noAttrs refuses every attribute (a filter carries none) and non-whitespace
// text in a container.
func noAttrs(n *xnode, where string) error {
	if len(n.attrs) > 0 {
		return notAllowed(where, "attribute %s on %s: a read filter carries no attributes", describeName(n.attrs[0].Name), describe(n))
	}
	return nil
}

// readContainer checks the attributes and text of a container in a filter
// and that it has at least one child.
func readContainer(n *xnode, where, why string) error {
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	if len(n.children) == 0 {
		return notAllowed(where, "an empty %s %s", describe(n), why)
	}
	return nil
}

// selectionNode checks that n is an empty selection node: no attributes,
// children, text (not even whitespace) or comments.
func selectionNode(n *xnode, where string) error {
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if len(n.children) > 0 || len(n.text) > 0 || n.comments > 0 {
		return notAllowed(where, "%s must be an empty selection node, like <%s/>", describe(n), n.name.Local)
	}
	return nil
}

func (r reader) interfaces(n *xnode, where string) error {
	if err := readContainer(n, where, "would read every interface with all its augments, including OSPF keys"); err != nil {
		return err
	}
	for _, c := range n.children {
		cw := childPath(where, c)
		if !c.is(nsInterfaces, "interface") {
			return notAllowed(cw, "unexpected element %s; <interfaces> may only contain <interface>", describe(c))
		}
		if err := r.iface(c, cw); err != nil {
			return err
		}
	}
	return nil
}

// iface checks one if:interface of a filter ("interface" is a Go keyword).
func (r reader) iface(n *xnode, where string) error {
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	var (
		selections int
		seen       = map[xml.Name]bool{}
	)
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsInterfaces, "name"):
			if err := noAttrs(c, cw); err != nil {
				return err
			}
			if _, err := leafText(c, cw); err != nil {
				return err
			}
			if len(c.text) == 0 {
				selections++ // <name/>: a selection node; otherwise a content match
			}
		case c.is(nsInterfaces, "description"), c.is(nsInterfaces, "enable"), c.is(nsInterfaces, "mtu"):
			if err := selectionNode(c, cw); err != nil {
				return err
			}
			selections++
		case c.is(nsBridge, "swport"):
			if err := r.swport(c, cw); err != nil {
				return err
			}
			selections++
		case c.is(nsLACP, "lacp"):
			// The lacp augment holds only short-timeout on this switch
			// (individual-port needs a feature it does not advertise), so
			// it is selected whole.
			if err := selectionNode(c, cw); err != nil {
				return err
			}
			selections++
		default:
			return notAllowed(cw, "%s is not read by the provider (an interface carries about 15 augments, including OSPF keys; read only name, description, enable, mtu, swport and lacp)", describe(c))
		}
	}
	if selections == 0 {
		return notAllowed(where, "an <interface> with only a content-match <name> would return the WHOLE interface with all its augments; name the leaves to read")
	}
	return nil
}

// swport checks br:swport in a filter: empty, or with empty children from
// {mode, pvid, allow-vlan}.
func (r reader) swport(n *xnode, where string) error {
	if len(n.children) == 0 {
		// A selection node for the whole container: the same rule as for
		// <description/>. Whitespace, a comment or an empty CDATA section
		// inside could be taken as a content match, which would make the
		// server return the WHOLE interface.
		return selectionNode(n, where)
	}
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	seen := map[xml.Name]bool{}
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		if !c.is(nsBridge, "mode") && !c.is(nsBridge, "pvid") && !c.is(nsBridge, "allow-vlan") {
			return notAllowed(cw, "%s is not read by the provider in swport (mode, pvid and allow-vlan only)", describe(c))
		}
		if err := selectionNode(c, cw); err != nil {
			return err
		}
	}
	return nil
}

func (r reader) bridge(n *xnode, where string) error {
	if err := readContainer(n, where, "would read the whole bridge configuration"); err != nil {
		return err
	}
	seen := map[xml.Name]bool{}
	for _, vlan := range n.children {
		vw := childPath(where, vlan)
		if !vlan.is(nsBridge, "vlan") {
			return notAllowed(vw, "unexpected element %s; <bridge> may only contain <vlan>", describe(vlan))
		}
		if err := noDuplicate(seen, vlan, vw); err != nil {
			return err
		}
		if err := readContainer(vlan, vw, "would read every VLAN with all its configuration; name the leaves to read"); err != nil {
			return err
		}
		for _, entry := range vlan.children {
			ew := childPath(vw, entry)
			if !entry.is(nsBridge, "entry") {
				return notAllowed(ew, "unexpected element %s; <vlan> may only contain <entry>", describe(entry))
			}
			if err := r.entry(entry, ew); err != nil {
				return err
			}
		}
	}
	return nil
}

// entry checks one br:entry of a filter.
func (r reader) entry(n *xnode, where string) error {
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	var (
		selections int
		seen       = map[xml.Name]bool{}
	)
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsBridge, "id"):
			if err := noAttrs(c, cw); err != nil {
				return err
			}
			v, err := leafText(c, cw)
			if err != nil {
				return err
			}
			if len(c.text) == 0 {
				selections++ // <id/>
				continue
			}
			if _, ok := parseCanonicalUint(trimXMLSpace(v)); !ok {
				return notAllowed(cw, "a content-match VLAN id must be a plain decimal number, not %q", abbreviate(v))
			}
		case c.is(nsBridge, "name"):
			if err := selectionNode(c, cw); err != nil {
				return err
			}
			selections++
		default:
			return notAllowed(cw, "%s is not read by the provider in a VLAN entry (id and name only)", describe(c))
		}
	}
	if selections == 0 {
		return notAllowed(where, "an <entry> without a selection node would return the whole VLAN entry; name the leaves to read")
	}
	return nil
}

func (r reader) netconfState(n *xnode, where string) error {
	if err := readContainer(n, where, "would read all of netconf-state, including every YANG schema"); err != nil {
		return err
	}
	seen := map[xml.Name]bool{}
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		if !c.is(nsMonitoring, "sessions") && !c.is(nsMonitoring, "datastores") {
			return notAllowed(cw, "%s is not read by the provider in netconf-state (sessions and datastores only)", describe(c))
		}
		if err := selectionNode(c, cw); err != nil {
			return err
		}
	}
	return nil
}
