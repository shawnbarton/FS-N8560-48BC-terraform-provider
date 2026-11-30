package fsmodel

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Data is the parsed content of a <data> reply from <get-config> or <get>.
//
// Pointer fields distinguish "leaf absent from the reply" (nil) from "leaf
// present" (non-nil). That matters: the switch omits an empty description
// but returns enable/mtu/mode/pvid even at their defaults.
type Data struct {
	// Interfaces in the order the switch returned them, which is unsorted.
	// Use SortedInterfaces for anything that compares or stores.
	Interfaces []Interface
	// VLANs in the order returned. Use SortedVLANs.
	VLANs []VLAN
	// NetconfState is non-nil only if the reply contained <netconf-state>.
	NetconfState *NetconfState
	// PortSpeeds holds the OpenConfig interfaces' ethernet/config/port-speed,
	// in reply order (openconfig.go).
	PortSpeeds []PortSpeed
	// AggregatePorts and AggregateMembers are FS aggregateports' groups and
	// member ports, in reply order; AggregateLoadBalance its global method
	// (aggregate.go).
	AggregatePorts       []AggregatePort
	AggregateMembers     []AggregateMember
	AggregateLoadBalance *string
	// LACPSystemPriority is OpenConfig's lacp/config/system-priority, and
	// LACPInterfaces its lacp/interfaces entries (aggregate.go).
	LACPSystemPriority *uint32
	LACPInterfaces     []LACPInterface
}

// Interface is one /interfaces/interface entry, limited to the leaves the
// provider reads. Any other child (augments from other modules, statistics,
// keepalive, ...) is ignored by the parser and never stored.
type Interface struct {
	Name        string
	Description *string // nil: leaf absent (the switch's way of saying "")
	Enable      *bool
	MTU         *uint32
	Swport      *Swport // nil: no <swport> in the reply (e.g. an SVI, Mg0, an aggregate port's member)
	// LACP is the FS lacp augment (aggregate.go); nil when absent.
	LACP *InterfaceLACP
}

// Swport is the bridge augment /interfaces/interface/swport.
type Swport struct {
	Mode *uint32
	PVID *uint32
	// AllowAddVLAN and AllowRmvVLAN are the allow-vlan leaf-lists, raw strings
	// as the switch returned them (e.g. ["1-4094"]). Normalise with
	// normalize.ParseVLANLeafList.
	AllowAddVLAN []string
	AllowRmvVLAN []string
	// HasAllowVLAN is true if an <allow-vlan> element was present at all.
	HasAllowVLAN bool
	// HasHybridVLAN is true if a <hybrid-vlan> element was present. The
	// provider does not model hybrid ports; this flag lets it refuse to
	// manage a port in a state it does not understand.
	HasHybridVLAN bool
}

// VLAN is one /bridge/vlan/entry. Only ID and Name are used by the provider;
// Mode, Subvlan and StatisticsEnable are parsed too, so that a reply that
// carries them is read whole.
type VLAN struct {
	ID               uint32
	Name             *string
	Mode             *uint32
	Subvlan          *string // the switch returns the literal string "NULL"
	StatisticsEnable *bool
}

// NetconfState is the part of ietf-netconf-monitoring the provider reads.
type NetconfState struct {
	Sessions   []Session
	Datastores []Datastore
}

// Session is /netconf-state/sessions/session. Identify sessions by ID only:
// FSOS reports Username as "NETCONF", and SourceHost is not reliable.
type Session struct {
	ID         uint64
	Transport  string
	Username   string
	SourceHost string
	LoginTime  string
}

// Datastore is /netconf-state/datastores/datastore.
type Datastore struct {
	Name string
	// Lock is nil when the datastore is not locked.
	Lock *DatastoreLock
}

// DatastoreLock is /netconf-state/datastores/datastore/locks (RFC 6022).
// The RFC models it as a choice: global-lock (with locked-by-session and
// locked-time) or partial-lock list. Only the global lock is parsed;
// Partial is true if any partial-lock entry was present.
type DatastoreLock struct {
	LockedBySession uint64
	LockedTime      string
	Partial         bool
}

// ParseData parses a reply's data. The input may be either:
//
//   - a complete <data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"> element
//     (as a whole <get-config> reply carries it), or
//   - the inner XML of <data>: zero or more top-level elements such as
//     <interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces">…</interfaces>
//     (this is what nemith's GetConfig returns).
//
// Elements are matched by namespace AND local name. Top-level elements in
// other namespaces, and unknown children, are skipped without error (the
// switch may return more than was asked for; the provider must still only
// look at what it manages). Malformed XML, a non-numeric value in a numeric
// leaf, or a boolean other than "true"/"false" is an error that names the
// path (for example "interfaces/interface[TF0/5]/mtu: invalid uint32 \"x\"").
// Whitespace around leaf text is trimmed for numeric and boolean leaves
// only; string leaves (description, name) are kept byte-for-byte.
// An empty input or an empty <data/> gives an empty, non-nil *Data.
//
// Beyond that, ParseData refuses replies it could misread rather than guess
// (each is an error naming the path):
//   - a list entry without its key (interface name, VLAN id, session-id,
//     datastore name), or the same key twice (two entries for TF0/5);
//   - a leaf or container the provider reads that appears twice in one entry;
//   - a known leaf that has child elements;
//   - an undeclared namespace prefix (its meaning is unknown; see xmltree.go);
//   - any other element in the NETCONF base namespace where module data is
//     expected: a whole <rpc-reply>, an <rpc-error>, <data> inside <data>,
//     or a module element without its own xmlns that therefore inherits the
//     namespace of <data>. Skipping it would silently read as "the switch
//     has nothing".
//
// Only one level of <data> is unwrapped: a top-level element
// {urn:ietf:params:xml:ns:netconf:base:1.0}data is replaced by its children.
// Text directly inside <data> is ignored. A UTF-8 byte order mark at the
// start of the input is skipped (Windows tools write one).
func ParseData(b []byte) (*Data, error) {
	top, err := parseFragment(b)
	if err != nil {
		return nil, fmt.Errorf("fsmodel: parse data: %w", err)
	}
	p := &dataParser{
		d:         &Data{},
		ifSeen:    make(map[string]bool),
		vlanSeen:  make(map[uint32]bool),
		sessSeen:  make(map[uint64]bool),
		storeSeen: make(map[string]bool),
		ocSeen:    make(map[string]bool),

		apSeen:       make(map[string]bool),
		memberSeen:   make(map[string]bool),
		apGlobalSeen: make(map[string]bool),
		ocLACPSeen:   make(map[string]bool),
		ocLACPIfSeen: make(map[string]bool),
	}
	for _, n := range top {
		if n.is(NSNetconf, "data") {
			for _, c := range n.elements() {
				if err := p.topLevel(c); err != nil {
					return nil, err
				}
			}
			continue
		}
		if err := p.topLevel(n); err != nil {
			return nil, err
		}
	}
	return p.d, nil
}

// Interface returns the entry with exactly this name (byte-for-byte match).
//
// The pointer refers to the entry inside d.Interfaces; no copy is made, so
// a change made through it changes d.
func (d *Data) Interface(name string) (*Interface, bool) {
	if d == nil {
		return nil, false
	}
	for i := range d.Interfaces {
		if d.Interfaces[i].Name == name {
			return &d.Interfaces[i], true
		}
	}
	return nil, false
}

// VLAN returns the entry with this id. Like Interface, the pointer refers to
// the entry inside d.VLANs.
func (d *Data) VLAN(id uint32) (*VLAN, bool) {
	if d == nil {
		return nil, false
	}
	for i := range d.VLANs {
		if d.VLANs[i].ID == id {
			return &d.VLANs[i], true
		}
	}
	return nil, false
}

// SortedInterfaces returns a copy of Interfaces sorted in natural port order:
// by prefix (TF, Hu, Vl, Mg, Nu, then anything else alphabetically), then by
// the numbers in the name compared numerically (TF0/2 before TF0/10).
//
// The copy is shallow: the slice is new, but its entries share the pointed-to
// leaf values (Description, Swport, ...) with d. Names that compare equal
// numerically ("TF0/01", "TF0/1") are ordered by plain string comparison, so
// the result is the same whatever order the switch used.
func (d *Data) SortedInterfaces() []Interface {
	if d == nil {
		return nil
	}
	out := slices.Clone(d.Interfaces)
	slices.SortStableFunc(out, func(a, b Interface) int { return comparePortNames(a.Name, b.Name) })
	return out
}

// SortedVLANs returns a copy of VLANs sorted by ID.
func (d *Data) SortedVLANs() []VLAN {
	if d == nil {
		return nil
	}
	out := slices.Clone(d.VLANs)
	slices.SortStableFunc(out, func(a, b VLAN) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// dataParser walks the tree from parseFragment and fills d. The *Seen maps
// detect duplicate list keys across the whole reply.
type dataParser struct {
	d         *Data
	ifSeen    map[string]bool
	vlanSeen  map[uint32]bool
	sessSeen  map[uint64]bool
	storeSeen map[string]bool
	ocSeen    map[string]bool

	// Aggregation (aggregate.go): group and member keys, the global
	// load-balance and OpenConfig's config, and its interface keys.
	apSeen, memberSeen, apGlobalSeen, ocLACPSeen, ocLACPIfSeen map[string]bool
}

// topLevel handles one top-level element of the data. Anything that is not
// one of the known containers, in its exact namespace, is skipped,
// except an element in the NETCONF base namespace: no YANG data node lives
// there, so it means the caller passed the wrong thing (a whole <rpc-reply>,
// or <data> inside <data>) or a module element lost its xmlns and inherited
// the namespace of <data>. Skipping it would read as "nothing exists".
func (p *dataParser) topLevel(n *node) error {
	switch {
	case n.name.Space == NSNetconf:
		return fmt.Errorf("fsmodel: parse data: unexpected <%s> in the NETCONF base namespace, where no data lives: "+
			"ParseData takes the <data> element of a reply or its contents (not a whole <rpc-reply>), "+
			"and each module element must declare its own namespace", n.name.Local)
	case n.is(NSInterfaces, "interfaces"):
		idx := 0
		for _, c := range n.elements() {
			if c.is(NSInterfaces, "interface") {
				idx++
				if err := p.iface(c, idx); err != nil {
					return err
				}
			}
		}
	case n.is(NSBridge, "bridge"):
		for _, v := range n.elements() {
			if !v.is(NSBridge, "vlan") {
				continue
			}
			idx := 0
			for _, c := range v.elements() {
				if c.is(NSBridge, "entry") {
					idx++
					if err := p.vlan(c, idx); err != nil {
						return err
					}
				}
			}
		}
	case n.is(NSOCInterfaces, "interfaces"):
		idx := 0
		for _, c := range n.elements() {
			if c.is(NSOCInterfaces, "interface") {
				idx++
				if err := p.ocInterface(c, idx); err != nil {
					return err
				}
			}
		}
	case n.is(NSAggregatePorts, "aggregateports"):
		return p.aggregatePorts(n)
	case n.is(NSOCLACP, "lacp"):
		return p.ocLACP(n)
	case n.is(NSMonitoring, "netconf-state"):
		if p.d.NetconfState == nil {
			p.d.NetconfState = &NetconfState{}
		}
		for _, c := range n.elements() {
			var err error
			switch {
			case c.is(NSMonitoring, "sessions"):
				err = p.sessions(c)
			case c.is(NSMonitoring, "datastores"):
				err = p.datastores(c)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// iface parses one /interfaces/interface entry; idx is its 1-based position,
// used in error messages until the name is known.
func (p *dataParser) iface(n *node, idx int) error {
	name, err := keyText(n, NSInterfaces, "name", fmt.Sprintf("interfaces/interface[#%d]", idx))
	if err != nil {
		return err
	}
	path := "interfaces/interface[" + name + "]"
	if p.ifSeen[name] {
		return pathErr(path, "the interface appears more than once")
	}
	p.ifSeen[name] = true

	it := Interface{Name: name}
	seen := make(map[string]bool)
	for _, c := range n.elements() {
		var err error
		switch {
		case c.is(NSInterfaces, "description"):
			it.Description, err = stringLeaf(c, path, seen)
		case c.is(NSInterfaces, "enable"):
			it.Enable, err = boolLeaf(c, path, seen)
		case c.is(NSInterfaces, "mtu"):
			it.MTU, err = uint32Leaf(c, path, seen)
		case c.is(NSBridge, "swport"):
			if err = once(c, path, seen); err == nil {
				it.Swport, err = parseSwport(c, path+"/swport")
			}
		case c.is(NSLACP, "lacp"):
			if err = once(c, path, seen); err == nil {
				it.LACP, err = parseInterfaceLACP(c, path+"/lacp")
			}
		}
		if err != nil {
			return err
		}
	}
	p.d.Interfaces = append(p.d.Interfaces, it)
	return nil
}

// parseSwport parses the bridge:swport augment of one interface.
func parseSwport(n *node, path string) (*Swport, error) {
	sp := &Swport{}
	seen := make(map[string]bool)
	for _, c := range n.elements() {
		var err error
		switch {
		case c.is(NSBridge, "mode"):
			sp.Mode, err = uint32Leaf(c, path, seen)
		case c.is(NSBridge, "pvid"):
			sp.PVID, err = uint32Leaf(c, path, seen)
		case c.is(NSBridge, "allow-vlan"):
			if err = once(c, path, seen); err == nil {
				sp.HasAllowVLAN = true
				err = parseAllowVLAN(c, path+"/allow-vlan", sp)
			}
		case c.is(NSBridge, "hybrid-vlan"):
			if err = once(c, path, seen); err == nil {
				sp.HasHybridVLAN = true
			}
		}
		if err != nil {
			return nil, err
		}
	}
	return sp, nil
}

// parseAllowVLAN reads the add-vlan and rmv-vlan leaf-lists of an
// allow-vlan container into sp, as raw strings in reply order.
func parseAllowVLAN(n *node, path string, sp *Swport) error {
	for _, c := range n.elements() {
		var dst *[]string
		switch {
		case c.is(NSBridge, "add-vlan"):
			dst = &sp.AllowAddVLAN
		case c.is(NSBridge, "rmv-vlan"):
			dst = &sp.AllowRmvVLAN
		default:
			continue
		}
		v, err := leafText(c, path)
		if err != nil {
			return err
		}
		*dst = append(*dst, v)
	}
	return nil
}

// vlan parses one /bridge/vlan/entry.
func (p *dataParser) vlan(n *node, idx int) error {
	where := fmt.Sprintf("bridge/vlan/entry[#%d]", idx)
	raw, err := keyText(n, NSBridge, "id", where)
	if err != nil {
		return err
	}
	id, err := parseUint(raw, 32, where+"/id")
	if err != nil {
		return err
	}
	v := VLAN{ID: uint32(id)}
	path := fmt.Sprintf("bridge/vlan/entry[%d]", v.ID)
	if p.vlanSeen[v.ID] {
		return pathErr(path, "the VLAN appears more than once")
	}
	p.vlanSeen[v.ID] = true

	seen := make(map[string]bool)
	for _, c := range n.elements() {
		var err error
		switch {
		case c.is(NSBridge, "name"):
			v.Name, err = stringLeaf(c, path, seen)
		case c.is(NSBridge, "mode"):
			v.Mode, err = uint32Leaf(c, path, seen)
		case c.is(NSBridge, "subvlan"):
			v.Subvlan, err = stringLeaf(c, path, seen)
		case c.is(NSBridge, "statistics-enable"):
			v.StatisticsEnable, err = boolLeaf(c, path, seen)
		}
		if err != nil {
			return err
		}
	}
	p.d.VLANs = append(p.d.VLANs, v)
	return nil
}

// sessions parses /netconf-state/sessions.
func (p *dataParser) sessions(n *node) error {
	idx := 0
	for _, c := range n.elements() {
		if !c.is(NSMonitoring, "session") {
			continue
		}
		idx++
		where := fmt.Sprintf("netconf-state/sessions/session[#%d]", idx)
		raw, err := keyText(c, NSMonitoring, "session-id", where)
		if err != nil {
			return err
		}
		id, err := parseUint(raw, 64, where+"/session-id")
		if err != nil {
			return err
		}
		path := fmt.Sprintf("netconf-state/sessions/session[%d]", id)
		if p.sessSeen[id] {
			return pathErr(path, "the session appears more than once")
		}
		p.sessSeen[id] = true

		s := Session{ID: id}
		seen := make(map[string]bool)
		for _, l := range c.elements() {
			var dst *string // which field of s this leaf goes into
			switch {
			case l.is(NSMonitoring, "transport"):
				dst = &s.Transport
			case l.is(NSMonitoring, "username"):
				dst = &s.Username
			case l.is(NSMonitoring, "source-host"):
				dst = &s.SourceHost
			case l.is(NSMonitoring, "login-time"):
				dst = &s.LoginTime
			default:
				continue
			}
			v, err := stringLeaf(l, path, seen)
			if err != nil {
				return err
			}
			*dst = *v
		}
		p.d.NetconfState.Sessions = append(p.d.NetconfState.Sessions, s)
	}
	return nil
}

// datastores parses /netconf-state/datastores. A <locks> element (a
// presence container in RFC 6022) makes Lock non-nil even if it is empty:
// "some lock is reported" is treated as locked.
func (p *dataParser) datastores(n *node) error {
	idx := 0
	for _, c := range n.elements() {
		if !c.is(NSMonitoring, "datastore") {
			continue
		}
		idx++
		name, err := keyText(c, NSMonitoring, "name", fmt.Sprintf("netconf-state/datastores/datastore[#%d]", idx))
		if err != nil {
			return err
		}
		path := "netconf-state/datastores/datastore[" + name + "]"
		if p.storeSeen[name] {
			return pathErr(path, "the datastore appears more than once")
		}
		p.storeSeen[name] = true

		ds := Datastore{Name: name}
		seen := make(map[string]bool)
		for _, l := range c.elements() {
			if !l.is(NSMonitoring, "locks") {
				continue
			}
			if err := once(l, path, seen); err != nil {
				return err
			}
			if ds.Lock, err = parseLocks(l, path+"/locks"); err != nil {
				return err
			}
		}
		p.d.NetconfState.Datastores = append(p.d.NetconfState.Datastores, ds)
	}
	return nil
}

// parseLocks parses /netconf-state/datastores/datastore/locks.
func parseLocks(n *node, path string) (*DatastoreLock, error) {
	lk := &DatastoreLock{}
	seen := make(map[string]bool)
	for _, c := range n.elements() {
		switch {
		case c.is(NSMonitoring, "global-lock"):
			if err := once(c, path, seen); err != nil {
				return nil, err
			}
			sub := path + "/global-lock"
			leaves := make(map[string]bool)
			for _, l := range c.elements() {
				switch {
				case l.is(NSMonitoring, "locked-by-session"):
					if err := once(l, sub, leaves); err != nil {
						return nil, err
					}
					raw, err := leafText(l, sub)
					if err != nil {
						return nil, err
					}
					if lk.LockedBySession, err = parseUint(raw, 64, sub+"/locked-by-session"); err != nil {
						return nil, err
					}
				case l.is(NSMonitoring, "locked-time"):
					v, err := stringLeaf(l, sub, leaves)
					if err != nil {
						return nil, err
					}
					lk.LockedTime = *v
				}
			}
		case c.is(NSMonitoring, "partial-lock"):
			lk.Partial = true
		}
	}
	return lk, nil
}

// keyText returns the text of the list key leaf of entry n. A missing key,
// or a key given twice, is an error: the entry cannot be identified.
func keyText(n *node, space, local, where string) (string, error) {
	var key *node
	for _, c := range n.elements() {
		if c.is(space, local) {
			if key != nil {
				return "", pathErr(where, fmt.Sprintf("key %q appears more than once", local))
			}
			key = c
		}
	}
	if key == nil {
		return "", pathErr(where, fmt.Sprintf("missing key %q", local))
	}
	return leafText(key, where)
}

// once records that the child c of the entry at path was seen, and fails
// if it was already: a leaf or container given twice is ambiguous.
func once(c *node, path string, seen map[string]bool) error {
	if seen[c.name.Local] {
		return pathErr(path+"/"+c.name.Local, "appears more than once")
	}
	seen[c.name.Local] = true
	return nil
}

// leafText returns the text of leaf n, exactly as received. A leaf with
// child elements is malformed.
func leafText(n *node, parent string) (string, error) {
	if n.hasElements() {
		return "", pathErr(parent+"/"+n.name.Local, "a leaf must not contain elements")
	}
	return n.textContent(), nil
}

// stringLeaf parses a string leaf, kept byte-for-byte (not trimmed).
func stringLeaf(n *node, parent string, seen map[string]bool) (*string, error) {
	if err := once(n, parent, seen); err != nil {
		return nil, err
	}
	s, err := leafText(n, parent)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// boolLeaf parses a YANG boolean leaf: "true" or "false" after trimming XML
// whitespace; anything else (including "1", "True") is an error.
func boolLeaf(n *node, parent string, seen map[string]bool) (*bool, error) {
	if err := once(n, parent, seen); err != nil {
		return nil, err
	}
	raw, err := leafText(n, parent)
	if err != nil {
		return nil, err
	}
	var b bool
	switch strings.Trim(raw, xmlSpace) {
	case "true":
		b = true
	case "false":
		b = false
	default:
		return nil, pathErr(parent+"/"+n.name.Local, fmt.Sprintf("invalid boolean %q (want \"true\" or \"false\")", raw))
	}
	return &b, nil
}

// uint32Leaf parses a YANG uint32 leaf.
func uint32Leaf(n *node, parent string, seen map[string]bool) (*uint32, error) {
	if err := once(n, parent, seen); err != nil {
		return nil, err
	}
	raw, err := leafText(n, parent)
	if err != nil {
		return nil, err
	}
	v, err := parseUint(raw, 32, parent+"/"+n.name.Local)
	if err != nil {
		return nil, err
	}
	u := uint32(v)
	return &u, nil
}

// parseUint parses an unsigned decimal of the given bit size after trimming
// XML whitespace. A sign ("+1", "-1"), a fraction or an out-of-range value is
// an error.
func parseUint(raw string, bits int, path string) (uint64, error) {
	v, err := strconv.ParseUint(strings.Trim(raw, xmlSpace), 10, bits)
	if err != nil {
		return 0, pathErr(path, fmt.Sprintf("invalid uint%d %q", bits, raw))
	}
	return v, nil
}

// pathErr formats a parse error that names where in the reply it is.
func pathErr(path, msg string) error {
	return fmt.Errorf("fsmodel: %s: %s", path, msg)
}

// portPrefixRank gives the order of the known name prefixes.
var portPrefixRank = map[string]int{"TF": 0, "Hu": 1, "Vl": 2, "Mg": 3, "Nu": 4}

// comparePortNames orders interface names naturally: by prefix (TF, Hu, Vl,
// Mg, Nu, then other prefixes alphabetically), then by the rest of the name
// with digit runs compared as numbers ("0/2" < "0/10"), then byte-wise as a
// final tie-break so that the order is total. It returns -1, 0 or +1, the
// convention used by slices.SortFunc and cmp.Compare.
func comparePortNames(a, b string) int {
	pa, ra := splitPrefix(a)
	pb, rb := splitPrefix(b)
	return cmp.Or(
		cmp.Compare(prefixRank(pa), prefixRank(pb)),
		strings.Compare(pa, pb),
		compareNatural(ra, rb),
		strings.Compare(a, b),
	)
}

func prefixRank(prefix string) int {
	if r, ok := portPrefixRank[prefix]; ok {
		return r
	}
	return len(portPrefixRank)
}

// splitPrefix splits "TF0/45" into "TF" and "0/45": the prefix is everything
// before the first ASCII digit.
func splitPrefix(s string) (prefix, rest string) {
	i := strings.IndexAny(s, "0123456789")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

// compareNatural compares two strings token by token, where a token is a run
// of ASCII digits or a run of other bytes. Digit runs compare as numbers
// (of any length, without overflow), other runs as strings, and a digit run
// sorts before a non-digit run.
func compareNatural(a, b string) int {
	for a != "" && b != "" {
		ta, da := nextToken(a)
		tb, db := nextToken(b)
		a, b = a[len(ta):], b[len(tb):]
		var c int
		switch {
		case da && db:
			c = compareDigits(ta, tb)
		case da != db:
			if da {
				c = -1
			} else {
				c = 1
			}
		default:
			c = strings.Compare(ta, tb)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b)) // the one with tokens left is greater
}

// nextToken returns the leading digit or non-digit run of s (s not empty).
func nextToken(s string) (tok string, digits bool) {
	digits = isDigit(s[0])
	i := 1
	for i < len(s) && isDigit(s[i]) == digits {
		i++
	}
	return s[:i], digits
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// compareDigits compares two runs of decimal digits as numbers.
func compareDigits(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	// A longer number (without leading zeros) is bigger; equal lengths
	// compare digit by digit, which string comparison does.
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}
