package sandbox

import (
	"encoding/xml"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

// Port speed: the one OpenConfig leaf the provider writes,
//
//	/oc-if:interfaces/interface[name]/oc-eth:ethernet/config/port-speed
//
// and the rule that comes with it. On the N8560-48BC an SFP28 port's speed
// is a setting of its GROUP of four (1-4, 5-8, …): a write to one port
// changes three others. So a speed edit must name every port of every group
// it touches, all four must be writable, and all four get the same speed. A
// group with a protected port is therefore never writable.
//
// A 100G port (Hu0/49-Hu0/56) has a speed of its own: it is written alone,
// 40G or 100G, or removed (back to the switch's default).

// OpenConfig namespaces (duplicated from fsmodel, like the others).
const (
	nsOCInterfaces = "http://openconfig.net/yang/interfaces"
	nsOCEthernet   = "http://openconfig.net/yang/interfaces/ethernet"
)

// portSpeedIdentities are the port-speed values the provider writes
// (openconfig-if-ethernet identities for the CLI's 1000, 10G and 25G). They
// must equal fsmodel's.
var portSpeedIdentities = [...]string{"SPEED_1GB", "SPEED_10GB", "SPEED_25GB"}

// hundredGigSpeedIdentities are the port-speed values the provider writes on
// a 100G port (the CLI's 40G and 100G). They must equal fsmodel's.
var hundredGigSpeedIdentities = [...]string{"SPEED_40GB", "SPEED_100GB"}

// CheckInterfaceSpeed returns nil if the provider may write name's own
// speed: a 100G port that CheckInterface allows. It is the plan-time check
// of fsnetconf_interface_speed; CheckEditConfig enforces the same on the XML.
func (p *Policy) CheckInterfaceSpeed(name string) error {
	if p == nil {
		return errNoPolicy
	}
	if err := p.CheckInterface(name); err != nil {
		return err
	}
	if !normalize.IsHundredGigPort(name) {
		return fmt.Errorf("%q: %w: only the 100G ports Hu0/49-Hu0/56 have a speed of their own; an SFP28 port's speed is its group's (fsnetconf_port_speed_group)", name, ErrNotAllowed)
	}
	return nil
}

// CheckSpeedGroup returns nil if ports is exactly one whole speed group of
// four SFP28 ports (normalize.SpeedGroup), in order, and every one of them
// may be written. It is the plan-time check of a speed resource; the wire
// check (CheckEditConfig) enforces the same rule on the XML.
//
// Order of checks, as everywhere in this package: the protections first
// (ErrProtected), for the ports listed AND the other members of their
// groups, because a speed write on TF0/6 would change TF0/5; then the shape
// (ErrNotAllowed): not four ports, a port listed twice, ports of two groups,
// a port that is not an SFP28 port, or the group not in order.
func (p *Policy) CheckSpeedGroup(ports []string) error {
	if p == nil {
		return errNoPolicy
	}
	var v verdict
	var group []string
	for _, name := range ports {
		v.add(p.CheckInterface(name))
		g, ok := normalize.SpeedGroup(name)
		if !ok {
			v.add(fmt.Errorf("%q: %w: port speed is set per group of four SFP28 ports (TF0/1-TF0/48); this is not one", name, ErrNotAllowed))
			continue
		}
		for _, m := range g {
			if m != name {
				if err := p.CheckInterface(m); err != nil {
					v.add(fmt.Errorf("a speed change on %s also changes %s: %w", name, m, err))
				}
			}
		}
		if group == nil {
			group = g
		} else if !slices.Equal(group, g) {
			v.add(fmt.Errorf("%w: %s and %s are in different speed groups (%s and %s); one resource manages one group", ErrNotAllowed, group[0], name, groupRange(group), groupRange(g)))
		}
	}
	if err := v.err(); err != nil {
		return err
	}
	switch {
	case len(ports) == 0:
		return fmt.Errorf("%w: no ports; list the four ports of one speed group", ErrNotAllowed)
	case !slices.Equal(ports, group):
		return fmt.Errorf("%w: ports %s: a speed group is four ports, listed in order: %s (port speed is set per group of four)",
			ErrNotAllowed, strings.Join(ports, ", "), strings.Join(group, ", "))
	}
	return nil
}

// speedProtectionPass runs before the allowlist, over every OpenConfig
// interface name in the edit: if another port of its speed group is
// protected, the edit is ErrProtected. A speed write on TF0/8 changes TF0/5,
// so with TF0/5 protected it is refused as such wherever it appears in the
// edit; the protection scan cannot see this, as TF0/8 itself is not
// protected. Names that are not plain text are left to the allowlist, which
// refuses them.
func (p *Policy) speedProtectionPass(roots []*xnode) error {
	for _, n := range roots {
		if !n.is(nsOCInterfaces, "interfaces") {
			continue
		}
		for _, entry := range n.children {
			for _, key := range entry.children {
				if !key.is(nsOCInterfaces, "name") {
					continue
				}
				where := childPath(childPath(childPath("", n), entry), key)
				name, err := leafText(key, where)
				if err != nil {
					continue
				}
				if err := p.groupProtected(name); err != nil {
					return fmt.Errorf("%s: %w", where, err)
				}
			}
		}
	}
	return nil
}

// groupProtected returns an ErrProtected error if another port of name's
// speed group is protected, and nil otherwise (also when name is not an
// SFP28 port: the other checks refuse that).
func (p *Policy) groupProtected(name string) error {
	g, ok := normalize.SpeedGroup(name)
	if !ok {
		return nil
	}
	for _, m := range g {
		if m == name {
			continue
		}
		if err := p.CheckInterface(m); errors.Is(err, ErrProtected) {
			return fmt.Errorf("a speed change on %s also changes %s: %w", name, m, err)
		}
	}
	return nil
}

// groupRange formats a group as "TF0/5-TF0/8".
func groupRange(g []string) string { return g[0] + "-" + g[len(g)-1] }

// speedEdits collects, across a whole edit, the port-speed value written on
// each OpenConfig port, so that checkSpeedGroups can see every group
// together.
type speedEdits struct {
	ports  []string          // in document order
	values map[string]string // port -> identity
	where  map[string]string // port -> its path, for messages
}

// editOCInterfaces checks oc-if:interfaces, the top of an OpenConfig speed
// edit:
//
//	oc-if:interfaces                    no operation attribute
//	  oc-if:interface                   no operation attribute; exactly two
//	                                    children: oc-if:name, then oc-eth:ethernet
//	    oc-if:name                      key; text must pass CheckInterface (exact);
//	                                    each port at most once in the edit
//	    oc-eth:ethernet                 no operation; exactly one oc-eth:config
//	      oc-eth:config                 no operation; exactly one oc-eth:port-speed
//	        oc-eth:port-speed           SFP28 port: op none|merge; SPEED_1GB, SPEED_10GB or SPEED_25GB
//	                                    100G port: op none|merge with SPEED_40GB or SPEED_100GB,
//	                                    or op remove with no value
//
// (oc-if: = http://openconfig.net/yang/interfaces, oc-eth: =
// http://openconfig.net/yang/interfaces/ethernet.) Anything else under
// OpenConfig is refused: config/name, mtu, enabled, any state element,
// auto-negotiate, duplex-mode, subinterfaces, any other module.
func (p *Policy) editOCInterfaces(n *xnode, where string, se *speedEdits) error {
	if _, err := editOp(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	for _, c := range n.children {
		cw := childPath(where, c)
		if !c.is(nsOCInterfaces, "interface") {
			return notAllowed(cw, "unexpected element %s; OpenConfig <interfaces> may only contain <interface>", describe(c))
		}
		if err := p.editOCInterface(c, cw, se); err != nil {
			return err
		}
	}
	return nil
}

// editOCInterface checks one oc-if:interface entry of a speed edit.
func (p *Policy) editOCInterface(n *xnode, where string, se *speedEdits) error {
	if _, err := editOp(n, where); err != nil {
		return fmt.Errorf("%w (an interface can never be created or deleted by the provider)", err)
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	key, err := listKey(n, where, nsOCInterfaces, "name")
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
	if err := p.CheckInterface(name); err != nil {
		return fmt.Errorf("%s: %w", kw, err)
	}
	if _, dup := se.values[name]; dup {
		return notAllowed(kw, "%q appears twice in one speed edit", name)
	}
	where = fmt.Sprintf("%s[name=%q]", where, name)

	const shape = "an OpenConfig interface entry carries exactly its name and ethernet/config/port-speed, the one OpenConfig leaf the provider writes"
	if len(n.children) != 2 || !n.children[1].is(nsOCEthernet, "ethernet") {
		return notAllowed(where, "%s", shape)
	}
	eth := n.children[1]
	ew := childPath(where, eth)
	if _, err := editOp(eth, ew); err != nil {
		return err
	}
	if err := containerText(eth, ew); err != nil {
		return err
	}
	if len(eth.children) != 1 || !eth.children[0].is(nsOCEthernet, "config") {
		return notAllowed(ew, "%s; no state, auto-negotiate or duplex-mode", shape)
	}
	cfg := eth.children[0]
	cw := childPath(ew, cfg)
	if _, err := editOp(cfg, cw); err != nil {
		return err
	}
	if err := containerText(cfg, cw); err != nil {
		return err
	}
	if len(cfg.children) != 1 || !cfg.children[0].is(nsOCEthernet, "port-speed") {
		return notAllowed(cw, "%s", shape)
	}
	ps := cfg.children[0]
	pw := childPath(cw, ps)
	hundredGig := normalize.IsHundredGigPort(name)
	ops := []string{opMerge}
	if hundredGig {
		ops = append(ops, opRemove)
	}
	op, err := editOp(ps, pw, ops...)
	if err != nil {
		return err
	}
	v, err := leafText(ps, pw)
	if err != nil {
		return err
	}
	// Exact, after trimming XML whitespace: a prefixed identity
	// ("oc-eth:SPEED_10GB") is refused, because what a prefix means depends
	// on declarations a server might read differently.
	v = trimXMLSpace(v)
	switch {
	case op == opRemove:
		if v != "" {
			return notAllowed(pw, "a remove of port-speed names no speed, but this one says %q", abbreviate(v))
		}
	case hundredGig:
		if !slices.Contains(hundredGigSpeedIdentities[:], v) {
			return notAllowed(pw, "port-speed %q on the 100G port %s: only %s are written (the CLI's 40G and 100G)", abbreviate(v), name, strings.Join(hundredGigSpeedIdentities[:], ", "))
		}
	case !slices.Contains(portSpeedIdentities[:], v):
		return notAllowed(pw, "port-speed %q: only %s are written (the CLI's 1000, 10G and 25G)", abbreviate(v), strings.Join(portSpeedIdentities[:], ", "))
	}
	if se.values == nil {
		se.values, se.where = map[string]string{}, map[string]string{}
	}
	se.ports = append(se.ports, name)
	se.values[name] = v
	se.where[name] = kw
	return nil
}

// checkSpeedGroups enforces the whole-group rule over everything one edit
// writes: for every group touched, all four ports are in the edit (and so
// passed CheckInterface), with the same value. A protected member is
// reported as such, before "missing".
func (p *Policy) checkSpeedGroups(se *speedEdits) error {
	for _, name := range se.ports {
		where := se.where[name]
		if normalize.IsHundredGigPort(name) {
			continue // a speed of its own, no group
		}
		g, ok := normalize.SpeedGroup(name)
		if !ok {
			return notAllowed(where, "port speed is written only on SFP28 ports (TF0/1-TF0/48), in groups of four, and on the 100G ports (Hu0/49-Hu0/56), one by one; %q is neither", name)
		}
		for _, m := range g {
			if err := p.CheckInterface(m); err != nil {
				return fmt.Errorf("%s: a speed change on %s also changes %s: %w", where, name, m, err)
			}
			v, present := se.values[m]
			if !present {
				return notAllowed(where, "a speed change on %s changes its whole group %s, but %s is not in the edit; every port of the group must be written together", name, groupRange(g), m)
			}
			if v != se.values[name] {
				return notAllowed(where, "the ports of group %s must get the same speed: %s %s, %s %s", groupRange(g), name, se.values[name], m, v)
			}
		}
	}
	return nil
}

// ocInterfaces checks an OpenConfig <interfaces> in a read filter. The only
// OpenConfig read is a port's speed:
//
//	oc-if:interfaces             must have at least one child
//	  oc-if:interface            must contain oc-eth:ethernet (a filter with
//	                             only a name would return the whole interface)
//	    oc-if:name               empty (selection) or text (content match)
//	    oc-eth:ethernet          exactly one oc-eth:config
//	      oc-eth:config          exactly one empty oc-eth:port-speed
//
// Nothing else: never the state container (the switch refuses
// state/negotiated-duplex-mode in any read), never config, mtu or enabled of
// openconfig-interfaces.
func (r reader) ocInterfaces(n *xnode, where string) error {
	if err := readContainer(n, where, "would read every OpenConfig interface with everything in it"); err != nil {
		return err
	}
	for _, c := range n.children {
		cw := childPath(where, c)
		if !c.is(nsOCInterfaces, "interface") {
			return notAllowed(cw, "unexpected element %s; OpenConfig <interfaces> may only contain <interface>", describe(c))
		}
		if err := r.ocInterface(c, cw); err != nil {
			return err
		}
	}
	return nil
}

func (r reader) ocInterface(n *xnode, where string) error {
	if err := noAttrs(n, where); err != nil {
		return err
	}
	if err := containerText(n, where); err != nil {
		return err
	}
	var (
		hasSpeed bool
		seen     = map[xml.Name]bool{}
	)
	for _, c := range n.children {
		cw := childPath(where, c)
		if err := noDuplicate(seen, c, cw); err != nil {
			return err
		}
		switch {
		case c.is(nsOCInterfaces, "name"):
			// Empty (every interface), or a content match.
			if err := noAttrs(c, cw); err != nil {
				return err
			}
			if _, err := leafText(c, cw); err != nil {
				return err
			}
		case c.is(nsOCEthernet, "ethernet"):
			if err := readPortSpeed(c, cw); err != nil {
				return err
			}
			hasSpeed = true
		default:
			return notAllowed(cw, "%s is not read by the provider; the only OpenConfig read is ethernet/config/port-speed", describe(c))
		}
	}
	if !hasSpeed {
		return notAllowed(where, "an OpenConfig <interface> without ethernet/config/port-speed would return the WHOLE interface; name the leaf to read")
	}
	return nil
}

// readPortSpeed checks oc-eth:ethernet in a filter: exactly
// <config><port-speed/></config>.
func readPortSpeed(eth *xnode, where string) error {
	const want = "an OpenConfig <ethernet> in a filter must be exactly <config><port-speed/></config>"
	if err := noAttrs(eth, where); err != nil {
		return err
	}
	if err := containerText(eth, where); err != nil {
		return err
	}
	if len(eth.children) != 1 || !eth.children[0].is(nsOCEthernet, "config") {
		return notAllowed(where, "%s", want)
	}
	cfg := eth.children[0]
	cw := childPath(where, cfg)
	if err := noAttrs(cfg, cw); err != nil {
		return err
	}
	if err := containerText(cfg, cw); err != nil {
		return err
	}
	if len(cfg.children) != 1 || !cfg.children[0].is(nsOCEthernet, "port-speed") {
		return notAllowed(cw, "%s", want)
	}
	return selectionNode(cfg.children[0], childPath(cw, cfg.children[0]))
}
