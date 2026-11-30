package sandbox

import (
	"encoding/xml"
	"fmt"
	"slices"
	"strings"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

// Link aggregation and LACP. The provider writes:
//
//   - FS aggregateports: a group's entry (aggregateport[name=Ag<N>]: its
//     load-balance, min-links and min-links-action), a member port's entry
//     (member[name=<port>]: ap-number and lacp-mode), and the switch-wide
//     load-balance;
//   - the FS lacp augment of a member port (interfaces/interface/lacp/
//     short-timeout);
//   - OpenConfig LACP: the switch's system priority (lacp/config/
//     system-priority) and a member's port priority (lacp/interfaces/
//     interface[name=<port>]/config/system-priority, which is where this
//     switch keeps a port's LACP priority).
//
// Never the status leaves the YANG marks writable (max-members,
// member-count, lacp-status, a group's member leaf-list), never OpenConfig
// state, and never OpenConfig's aggregate-id (the FS member list is the one
// written).
//
// A port leaving a group, and a new group, are access ports in VLAN 1 by
// FSOS's own doing: no write names VLAN 1. A port leaving a group also comes
// out shut down; right after it leaves, the member resource may write its
// enable back to true (CheckRestoreEnable).
//
// A protected interface (port or group) is refused as a member, as a group,
// and in a group's settings.

// The namespaces (duplicated from fsmodel, like the others).
const (
	nsAggregatePorts = "urn:fs:params:xml:ns:yang:aggregateports"
	nsLACP           = "urn:fs:params:xml:ns:yang:lacp"
	nsOCLACP         = "http://openconfig.net/yang/lacp"
)

// loadBalanceMethods are the methods the provider writes, for a group and
// for the switch (they must equal fsmodel's).
var loadBalanceMethods = [...]string{"src-mac", "dst-mac", "src-dst-mac", "src-ip", "dst-ip", "src-dst-ip"}

// Limits: `aggregateport member minimum <1-16>`, priorities <0-65535>.
const (
	minLinksMin     = 1
	minLinksMax     = 16
	maxLACPPriority = 65535
)

// CheckAggregatePort returns nil if the provider may write the group
// Ag<n>: its entry, and its interface and switchport settings. n must be
// 1-255; the name must then pass CheckInterface (not protected).
func (p *Policy) CheckAggregatePort(n int) error {
	if p == nil {
		return errNoPolicy
	}
	if n < normalize.MinAggregatePort || n > normalize.MaxAggregatePort {
		return fmt.Errorf("aggregate port %d: %w: aggregate ports are numbered %d-%d", n, ErrNotAllowed, normalize.MinAggregatePort, normalize.MaxAggregatePort)
	}
	return p.CheckInterface(normalize.AggregatePortName(n))
}

// CheckAggregateMember returns nil if the provider may write name as a
// member port: its member entry, its lacp augment and its OpenConfig LACP
// entry. The port must pass CheckInterface (a protected port is
// ErrProtected), and it must be a TF or Hu port (ErrNotAllowed).
func (p *Policy) CheckAggregateMember(name string) error {
	if p == nil {
		return errNoPolicy
	}
	if err := p.CheckInterface(name); err != nil {
		return err
	}
	if !normalize.IsPhysicalPortName(name) {
		return fmt.Errorf("interface %q: %w: only a port (TF0/1-TF0/48, Hu0/49-Hu0/56) can be a member of an aggregate port", name, ErrNotAllowed)
	}
	return nil
}

// CheckRestoreEnable returns nil if the provider may write name's enable
// back to true right after the port left an aggregate port: the switch shuts
// a leaving port down, and the member resource brings it back up if it was
// up before. It is CheckInterface: a protected port stays protected.
func (p *Policy) CheckRestoreEnable(name string) error {
	if p == nil {
		return errNoPolicy
	}
	return p.CheckInterface(name)
}

// ---------------------------------------------------------------------------
// Edits (CheckEditConfig)
// ---------------------------------------------------------------------------

// editAggregatePorts checks ap:aggregateports in an edit:
//
//	ap:aggregateports            no operation
//	  ap:aggregateport           op none|merge|delete; key name first: Ag1-Ag255,
//	                             passing CheckAggregatePort; a delete carries the key only
//	    ap:load-balance          op none|merge; one of the six methods
//	    ap:min-links             op none|merge; 1-16, canonical
//	    ap:min-links-action      op none|merge with "shutdown", or remove with no value
//	  ap:member                  op none|merge|delete; key name first, passing
//	                             CheckAggregateMember; a delete carries the key only
//	    ap:ap-number             required in a merge; op none|merge; 1-255, canonical,
//	                             and the group must pass CheckAggregatePort
//	    ap:lacp-mode             op none|merge; "active" or "passive"
//	  ap:load-balance            the switch's method: op none|merge with one of the
//	                             six methods, or remove with no value
//
// (ap: = urn:fs:params:xml:ns:yang:aggregateports.) Refused: max-members,
// member-count, a group's member leaf-list, lacp-status, primary-port,
// "remove" on an entry, and anything else.
func (p *Policy) editAggregatePorts(n *xnode, where string, ae *aggregateEdits) error {
	if _, err := editOp(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	for _, c := range n.children {
		cw := childPath(where, c)
		var err error
		switch {
		case c.is(nsAggregatePorts, "aggregateport"):
			err = p.editAggregateGroup(c, cw, ae.groups)
		case c.is(nsAggregatePorts, "member"):
			err = p.editAggregateMember(c, cw, ae.members)
		case c.is(nsAggregatePorts, "load-balance"):
			if ae.global {
				err = notAllowed(cw, "the global load-balance appears twice in one edit")
			} else {
				ae.global = true
				err = loadBalanceLeaf(c, cw, true)
			}
		default:
			err = notAllowed(cw, "%s is not something the provider writes in aggregateports (aggregateport, member and load-balance only)", describe(c))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// aggregateEdits collects, across a whole edit, what its aggregation parts
// name, so that nothing is named twice (two entries for one member, in two
// top-level elements, would leave the switch to pick one).
type aggregateEdits struct {
	groups, members, ocPorts map[string]bool
	global, ocGlobal         bool
}

func newAggregateEdits() *aggregateEdits {
	return &aggregateEdits{groups: map[string]bool{}, members: map[string]bool{}, ocPorts: map[string]bool{}}
}

// editAggregateGroup checks one ap:aggregateport entry.
func (p *Policy) editAggregateGroup(n *xnode, where string, done map[string]bool) error {
	op, err := editOp(n, where, opMerge, opDelete)
	if err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	key, err := listKey(n, where, nsAggregatePorts, "name")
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
	num, ok := normalize.AggregatePortNumber(name)
	if !ok {
		return notAllowed(kw, "an aggregate port is named Ag1-Ag255, not %q", abbreviate(name))
	}
	if err := p.CheckAggregatePort(num); err != nil {
		return fmt.Errorf("%s: %w", kw, err)
	}
	if done[name] {
		return notAllowed(kw, "%s appears twice in one edit", name)
	}
	done[name] = true
	where = fmt.Sprintf("%s[name=%q]", where, name)
	if op == opDelete && len(n.children) != 1 {
		return notAllowed(where, "a deleted aggregate port's entry carries its name only")
	}
	seen := map[xml.Name]bool{}
	for _, c := range n.children[1:] {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsAggregatePorts, "load-balance"):
			err = loadBalanceLeaf(c, cw, false)
		case c.is(nsAggregatePorts, "min-links"):
			err = uintLeaf(c, cw, minLinksMin, minLinksMax)
		case c.is(nsAggregatePorts, "min-links-action"):
			err = minLinksActionLeaf(c, cw)
		case c.is(nsAggregatePorts, "max-members"), c.is(nsAggregatePorts, "member-count"), c.is(nsAggregatePorts, "member"):
			err = notAllowed(cw, "%s is status, which the provider never writes (the YANG marks it writable)", describe(c))
		default:
			err = notAllowed(cw, "%s is not something the provider writes on an aggregate port (load-balance, min-links and min-links-action only)", describe(c))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// editAggregateMember checks one ap:member entry.
func (p *Policy) editAggregateMember(n *xnode, where string, done map[string]bool) error {
	op, err := editOp(n, where, opMerge, opDelete)
	if err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	key, err := listKey(n, where, nsAggregatePorts, "name")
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
	if err := p.CheckAggregateMember(name); err != nil {
		return fmt.Errorf("%s: %w", kw, err)
	}
	if done[name] {
		return notAllowed(kw, "%q appears twice in one edit", name)
	}
	done[name] = true
	where = fmt.Sprintf("%s[name=%q]", where, name)
	if op == opDelete {
		if len(n.children) != 1 {
			return notAllowed(where, "a deleted member's entry carries its name only")
		}
		return nil
	}
	seen := map[xml.Name]bool{}
	group := false
	for _, c := range n.children[1:] {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsAggregatePorts, "ap-number"):
			if _, err := editOp(c, cw, opMerge); err != nil {
				return err
			}
			v, err := leafText(c, cw)
			if err != nil {
				return err
			}
			num, ok := parseCanonicalUint(trimXMLSpace(v))
			if !ok {
				return notAllowed(cw, "ap-number %q is not written as a plain decimal number", abbreviate(v))
			}
			if err := p.CheckAggregatePort(num); err != nil {
				return fmt.Errorf("%s: %w", cw, err)
			}
			group = true
		case c.is(nsAggregatePorts, "lacp-mode"):
			if _, err := editOp(c, cw, opMerge); err != nil {
				return err
			}
			v, err := leafText(c, cw)
			if err != nil {
				return err
			}
			if v = trimXMLSpace(v); v != "active" && v != "passive" {
				return notAllowed(cw, "lacp-mode %q: only \"active\" and \"passive\" are written (a static member has none)", abbreviate(v))
			}
		case c.is(nsAggregatePorts, "lacp-status"):
			return notAllowed(cw, "lacp-status is status, which the provider never writes (the YANG marks it writable)")
		default:
			return notAllowed(cw, "%s is not something the provider writes on a member (ap-number and lacp-mode only)", describe(c))
		}
	}
	if !group {
		return notAllowed(where, "a member's entry is written with its ap-number, so that its aggregate port is checked too")
	}
	return nil
}

// loadBalanceLeaf checks a load-balance leaf: merged with one of the six
// methods, or (global only) removed with no value.
func loadBalanceLeaf(n *xnode, where string, global bool) error {
	ops := []string{opMerge}
	if global {
		ops = append(ops, opRemove)
	}
	op, err := editOp(n, where, ops...)
	if err != nil {
		return err
	}
	v, err := leafText(n, where)
	if err != nil {
		return err
	}
	v = trimXMLSpace(v)
	if op == opRemove {
		if v != "" {
			return notAllowed(where, "a remove of load-balance names no method, but this one says %q", abbreviate(v))
		}
		return nil
	}
	if !slices.Contains(loadBalanceMethods[:], v) {
		return notAllowed(where, "load-balance %q: only %s are written", abbreviate(v), strings.Join(loadBalanceMethods[:], ", "))
	}
	return nil
}

// minLinksActionLeaf checks min-links-action: merged "shutdown", or removed
// with no value.
func minLinksActionLeaf(n *xnode, where string) error {
	op, err := editOp(n, where, opMerge, opRemove)
	if err != nil {
		return err
	}
	v, err := leafText(n, where)
	if err != nil {
		return err
	}
	switch v = trimXMLSpace(v); {
	case op == opRemove && v != "":
		return notAllowed(where, "a remove of min-links-action names no action, but this one says %q", abbreviate(v))
	case op != opRemove && v != "shutdown":
		return notAllowed(where, "min-links-action %q: only \"shutdown\" is written", abbreviate(v))
	}
	return nil
}

// uintLeaf checks a merged unsigned leaf in lo..hi, written canonically.
func uintLeaf(n *xnode, where string, lo, hi int) error {
	if _, err := editOp(n, where, opMerge); err != nil {
		return err
	}
	v, err := leafText(n, where)
	if err != nil {
		return err
	}
	num, ok := parseCanonicalUint(trimXMLSpace(v))
	if !ok {
		return notAllowed(where, "%s %q is not written as a plain decimal number", n.name.Local, abbreviate(v))
	}
	if num < lo || num > hi {
		return notAllowed(where, "%s %d is outside %d-%d", n.name.Local, num, lo, hi)
	}
	return nil
}

// editInterfaceLACP checks the FS lacp augment of an interface (the entry
// carries nothing else; editInterface checks the port):
//
//	lacp:lacp                    no operation; exactly one lacp:short-timeout
//	  lacp:short-timeout         op none|merge with "true" or "false", or remove
//	                             with no value
func editInterfaceLACP(n *xnode, where string) error {
	if _, err := editOp(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	if len(n.children) != 1 || !n.children[0].is(nsLACP, "short-timeout") {
		return notAllowed(where, "the lacp augment carries exactly short-timeout, the one LACP setting of a port the provider writes there (individual-port needs a feature the switch does not advertise)")
	}
	st := n.children[0]
	sw := childPath(where, st)
	op, err := editOp(st, sw, opMerge, opRemove)
	if err != nil {
		return err
	}
	v, err := leafText(st, sw)
	if err != nil {
		return err
	}
	switch v = trimXMLSpace(v); {
	case op == opRemove && v != "":
		return notAllowed(sw, "a remove of short-timeout carries no value, but this one says %q", abbreviate(v))
	case op != opRemove && v != "true" && v != "false":
		return notAllowed(sw, "short-timeout must be \"true\" or \"false\", not %q", abbreviate(v))
	}
	return nil
}

// editOCLACP checks oc-lacp:lacp in an edit:
//
//	oc-lacp:lacp                 no operation
//	  oc-lacp:config             no operation; exactly one system-priority
//	    oc-lacp:system-priority  op none|merge; 0-65535, canonical
//	  oc-lacp:interfaces         no operation
//	    oc-lacp:interface        no operation; exactly the key name (passing
//	                             CheckAggregateMember: a member port, never a
//	                             group) and config, each port once
//	      oc-lacp:config         no operation; exactly one system-priority
//	        oc-lacp:system-priority  op none|merge; 0-65535: the port priority
//
// (oc-lacp: = http://openconfig.net/yang/lacp.) Refused: state, members,
// interval, lacp-mode, system-id-mac, config/name, any operation on a
// container or list entry.
func (p *Policy) editOCLACP(n *xnode, where string, ae *aggregateEdits) error {
	if _, err := editOp(n, where); err != nil {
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
		switch {
		case c.is(nsOCLACP, "config"):
			if ae.ocGlobal {
				return notAllowed(cw, "the system priority appears twice in one edit")
			}
			ae.ocGlobal = true
			if err := ocPriorityConfig(c, cw); err != nil {
				return err
			}
		case c.is(nsOCLACP, "interfaces"):
			if err := p.editOCLACPInterfaces(c, cw, ae.ocPorts); err != nil {
				return err
			}
		default:
			return notAllowed(cw, "%s is not something the provider writes in OpenConfig LACP (config/system-priority and the member ports' config/system-priority only)", describe(c))
		}
	}
	return nil
}

func (p *Policy) editOCLACPInterfaces(n *xnode, where string, done map[string]bool) error {
	if _, err := editOp(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	for _, c := range n.children {
		cw := childPath(where, c)
		if !c.is(nsOCLACP, "interface") {
			return notAllowed(cw, "unexpected element %s; OpenConfig LACP <interfaces> may only contain <interface>", describe(c))
		}
		if _, err := editOp(c, cw); err != nil {
			return fmt.Errorf("%w (an LACP interface entry is never created or deleted by the provider)", err)
		}
		if err := containerText(c, cw); err != nil {
			return err
		}
		key, err := listKey(c, cw, nsOCLACP, "name")
		if err != nil {
			return err
		}
		kw := childPath(cw, key)
		if _, err := editOp(key, kw); err != nil {
			return err
		}
		name, err := leafText(key, kw)
		if err != nil {
			return err
		}
		if err := p.CheckAggregateMember(name); err != nil {
			return fmt.Errorf("%s: %w", kw, err)
		}
		if done[name] {
			return notAllowed(kw, "%q appears twice in one edit", name)
		}
		done[name] = true
		ew := fmt.Sprintf("%s[name=%q]", cw, name)
		if len(c.children) != 2 || !c.children[1].is(nsOCLACP, "config") {
			return notAllowed(ew, "an OpenConfig LACP interface entry carries exactly its name and config/system-priority, the member's port priority on this switch")
		}
		if err := ocPriorityConfig(c.children[1], childPath(ew, c.children[1])); err != nil {
			return err
		}
	}
	return nil
}

// ocPriorityConfig checks an OpenConfig LACP config container that carries
// exactly one system-priority.
func ocPriorityConfig(n *xnode, where string) error {
	if _, err := editOp(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	if len(n.children) != 1 || !n.children[0].is(nsOCLACP, "system-priority") {
		return notAllowed(where, "an OpenConfig LACP config carries exactly system-priority (never interval, lacp-mode, system-id-mac or name)")
	}
	return uintLeaf(n.children[0], childPath(where, n.children[0]), 0, maxLACPPriority)
}

// ---------------------------------------------------------------------------
// Reads (CheckReadFilter)
// ---------------------------------------------------------------------------

// aggregatePorts checks ap:aggregateports in a filter:
//
//	ap:aggregateports            at least one child
//	  ap:aggregateport           a name (empty: every group; or a content match) and
//	                             empty selection nodes from {max-members, member-count,
//	                             load-balance, min-links, min-links-action}; a content
//	                             name needs at least one of them
//	  ap:member                  a name (empty or content) and empty selection nodes
//	                             from {ap-number, lacp-mode}; a content name needs one
//	  ap:load-balance            empty (the global method)
//
// Never a group's member leaf-list, lacp-status or primary-port.
func (r reader) aggregatePorts(n *xnode, where string) error {
	if err := readContainer(n, where, "would read every aggregate port and member"); err != nil {
		return err
	}
	seen := map[xml.Name]bool{}
	for _, c := range n.children {
		cw := childPath(where, c)
		var err error
		switch {
		case c.is(nsAggregatePorts, "aggregateport"):
			err = r.aggregateEntry(c, cw, groupReadLeaves, "max-members, member-count, load-balance, min-links and min-links-action")
		case c.is(nsAggregatePorts, "member"):
			err = r.aggregateEntry(c, cw, memberReadLeaves, "ap-number and lacp-mode")
		case c.is(nsAggregatePorts, "load-balance"):
			if err = noDuplicate(seen, c, cw); err == nil {
				err = selectionNode(c, cw)
			}
		default:
			err = notAllowed(cw, "%s is not read by the provider in aggregateports (aggregateport, member and load-balance only)", describe(c))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// The leaves a filter may select in a group and in a member entry.
var (
	groupReadLeaves  = []string{"max-members", "member-count", "load-balance", "min-links", "min-links-action"}
	memberReadLeaves = []string{"ap-number", "lacp-mode"}
)

// aggregateEntry checks one ap:aggregateport or ap:member entry of a
// filter: a name (empty, or a content match) and selection nodes from
// leaves, which list names for messages.
func (r reader) aggregateEntry(n *xnode, where string, leaves []string, list string) error {
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	var (
		contentName *string
		hasName     bool
		selected    []string
		seen        = map[xml.Name]bool{}
	)
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsAggregatePorts, "name"):
			if err := noAttrs(c, cw); err != nil {
				return err
			}
			v, err := leafText(c, cw)
			if err != nil {
				return err
			}
			hasName = true
			if len(c.text) > 0 {
				contentName = &v
			}
		case c.name.Space == nsAggregatePorts && slices.Contains(leaves, c.name.Local):
			if err := selectionNode(c, cw); err != nil {
				return err
			}
			selected = append(selected, c.name.Local)
		default:
			return notAllowed(cw, "%s is not read by the provider in %s (%s only)", describe(c), describe(n), list)
		}
	}
	switch {
	case !hasName:
		return notAllowed(where, "%s without a <name>: name the entries to read, or select every name with <name/>", describe(n))
	case contentName != nil && len(selected) == 0:
		return notAllowed(where, "%s with only a content-match <name> would return the whole entry; name the leaves to read", describe(n))
	}
	return nil
}

// ocLACP checks oc-lacp:lacp in a filter:
//
//	oc-lacp:lacp                 at least one child
//	  oc-lacp:config             exactly one empty system-priority
//	  oc-lacp:interfaces         at least one interface
//	    oc-lacp:interface        a name (empty or content) and config, exactly one
//	                             empty system-priority
//
// Never state, members or counters.
func (r reader) ocLACP(n *xnode, where string) error {
	if err := readContainer(n, where, "would read all of OpenConfig LACP, every member's state included"); err != nil {
		return err
	}
	seen := map[xml.Name]bool{}
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsOCLACP, "config"):
			if err := readOCPriority(c, cw); err != nil {
				return err
			}
		case c.is(nsOCLACP, "interfaces"):
			if err := readContainer(c, cw, "would read every LACP interface with its state"); err != nil {
				return err
			}
			for _, itf := range c.children {
				iw := childPath(cw, itf)
				if err := r.ocLACPInterface(itf, iw); err != nil {
					return err
				}
			}
		default:
			return notAllowed(cw, "%s is not read by the provider in OpenConfig LACP (config/system-priority only; never state)", describe(c))
		}
	}
	return nil
}

func (r reader) ocLACPInterface(n *xnode, where string) error {
	if !n.is(nsOCLACP, "interface") {
		return notAllowed(where, "unexpected element %s; OpenConfig LACP <interfaces> may only contain <interface>", describe(n))
	}
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	hasPriority := false
	seen := map[xml.Name]bool{}
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsOCLACP, "name"):
			// Empty (every member), or a content match.
			if err := noAttrs(c, cw); err != nil {
				return err
			}
			if _, err := leafText(c, cw); err != nil {
				return err
			}
		case c.is(nsOCLACP, "config"):
			if err := readOCPriority(c, cw); err != nil {
				return err
			}
			hasPriority = true
		default:
			return notAllowed(cw, "%s is not read by the provider (an LACP interface's config/system-priority only; never state or members)", describe(c))
		}
	}
	if !hasPriority {
		return notAllowed(where, "an OpenConfig LACP <interface> without config/system-priority would return the whole entry, its members' state included")
	}
	return nil
}

// readOCPriority checks oc-lacp:config in a filter: exactly
// <config><system-priority/></config>.
func readOCPriority(n *xnode, where string) error {
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	if len(n.children) != 1 || !n.children[0].is(nsOCLACP, "system-priority") {
		return notAllowed(where, "an OpenConfig LACP <config> in a filter must be exactly <config><system-priority/></config>")
	}
	return selectionNode(n.children[0], childPath(where, n.children[0]))
}
