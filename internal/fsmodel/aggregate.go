package fsmodel

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Link aggregation and LACP. Three models, as the switch serves them:
//
//   - FS "aggregateports" (revision 2022-02-10): the groups
//     /aggregateports/aggregateport[name], the member ports
//     /aggregateports/member[name] and the switch-wide method
//     /aggregateports/load-balance;
//   - FS "lacp" (revision 2023-05-29): the augment
//     /interfaces/interface/lacp/short-timeout of each LACP member;
//   - OpenConfig "openconfig-lacp" (2020-07-02): the switch's LACP system
//     priority /lacp/config/system-priority and, on this switch, each LACP
//     member's PORT priority in /lacp/interfaces/interface[name=<port>]/
//     config/system-priority (the model describes the LAG's system priority
//     there).
//
// A group is also the interface "Ag<N>", with the same description, enable,
// mtu and swport leaves as a port: those use the interface builders.
//
// The YANG marks every leaf of the two FS models writable, status leaves
// (max-members, member-count, lacp-status) included, and FS's copy of
// OpenConfig has no "config false" on its state containers. The builders
// here never write any of them, nor OpenConfig's aggregate-id: the FS member
// list is the one written.

// The namespaces of the three models.
const (
	NSAggregatePorts = "urn:fs:params:xml:ns:yang:aggregateports"
	NSLACP           = "urn:fs:params:xml:ns:yang:lacp"
	NSOCLACP         = "http://openconfig.net/yang/lacp"
)

// AggregatePort is one /aggregateports/aggregateport entry: a group.
type AggregatePort struct {
	Name string // "Ag10"
	// MaxMembers and MemberCount are status (16, and the number of member
	// ports); read only.
	MaxMembers  *uint32
	MemberCount *uint32
	// LoadBalance is the group's EFFECTIVE method: a group without one of
	// its own reads the global method.
	LoadBalance *string
	// MinLinks reads 1 when not set.
	MinLinks *uint32
	// MinLinksAction is "shutdown" when set, nil otherwise.
	MinLinksAction *string
}

// AggregateMember is one /aggregateports/member entry: a port in a group.
type AggregateMember struct {
	Name string // "TF0/5"
	// APNumber is the group's number: 10 for Ag10.
	APNumber *uint32
	// LACPMode is "active" or "passive" for an LACP member, nil for a
	// static one.
	LACPMode *string
	// LACPStatus is operational ("susp", "down"); read only.
	LACPStatus *string
}

// InterfaceLACP is the FS lacp augment of one interface.
type InterfaceLACP struct {
	// ShortTimeout is the CLI's `lacp short-timeout`: true or false on an
	// LACP member; the whole augment is absent on a static member and on a
	// port outside groups.
	ShortTimeout *bool
}

// LACPInterface is one OpenConfig /lacp/interfaces/interface entry. On this
// switch there is one per LACP member port, and one per group (which holds
// only system-id-mac and the members' state, never read).
type LACPInterface struct {
	Name string
	// Interval ("FAST", "SLOW") and LACPMode ("ACTIVE", "PASSIVE") mirror
	// the FS settings; read only.
	Interval *string
	LACPMode *string
	// SystemPriority is a member port's PORT priority on this switch.
	SystemPriority *uint32
}

// LACP modes as the provider's mode attribute spells them. "active" and
// "passive" are FS lacp-mode values; "static" is a member without one.
const (
	LACPModeActive  = "active"
	LACPModePassive = "passive"
	LACPModeStatic  = "static"
)

// LACPModes returns the modes in the provider's spelling: active, passive,
// static.
func LACPModes() []string { return []string{LACPModeActive, LACPModePassive, LACPModeStatic} }

// Mode returns the member's mode in the provider's spelling: "active" or
// "passive" from lacp-mode, "static" without one. For any other lacp-mode
// it returns the value read, and false.
func (m *AggregateMember) Mode() (string, bool) {
	switch {
	case m.LACPMode == nil:
		return LACPModeStatic, true
	case *m.LACPMode == LACPModeActive, *m.LACPMode == LACPModePassive:
		return *m.LACPMode, true
	}
	return *m.LACPMode, false
}

// loadBalanceMethods are the methods the provider writes, as the switch
// spells them (the CLI's `aggregateport load-balance ?` on a group).
// "enhanced" is left out: it needs a profile name.
var loadBalanceMethods = [...]string{"src-mac", "dst-mac", "src-dst-mac", "src-ip", "dst-ip", "src-dst-ip"}

// LoadBalanceMethods returns the methods the provider writes.
func LoadBalanceMethods() []string { return slices.Clone(loadBalanceMethods[:]) }

// IsLoadBalanceMethod reports whether v is one of them (exact match).
func IsLoadBalanceMethod(v string) bool { return slices.Contains(loadBalanceMethods[:], v) }

// Defaults and limits read on this switch or given by the CLI.
const (
	// DefaultLoadBalance is the global method with none configured; a
	// group without a method of its own reads the global one.
	DefaultLoadBalance = "enhanced profile"
	// MinLinksMin, MinLinksMax: `aggregateport member minimum <1-16>`.
	MinLinksMin = 1
	MinLinksMax = 16
	// DefaultMinLinks is what a group without the setting reads.
	DefaultMinLinks = 1
	// MinLinksActionShutdown is the only minimum-links action.
	MinLinksActionShutdown = "shutdown"
	// MaxMembers is a group's maximum number of ports (max-members).
	MaxMembers = 16
	// DefaultLACPSystemPriority is the system priority with none
	// configured, and the port priority of a member without one: the CLI's
	// default, and what the switch reads.
	DefaultLACPSystemPriority = 32768
	// MaxLACPPriority bounds both priorities: <0-65535> on the CLI, uint16
	// in OpenConfig.
	MaxLACPPriority = 65535
)

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

// AggregateFilter says what one read of /aggregateports selects. The
// builder puts everything in ONE <aggregateports> element, in YANG order.
type AggregateFilter struct {
	// Groups selects these groups' settings and status, by name ("Ag10"):
	// <aggregateport><name>Ag10</name><max-members/><member-count/>
	// <load-balance/><min-links/><min-links-action/></aggregateport>.
	Groups []string
	// GroupNames selects the name of every group:
	// <aggregateport><name/></aggregateport>.
	GroupNames bool
	// Members selects these ports' group and mode:
	// <member><name>TF0/5</name><ap-number/><lacp-mode/></member>.
	Members []string
	// MemberGroups selects every member port's name and group:
	// <member><name/><ap-number/></member>.
	MemberGroups bool
	// LoadBalance selects the global method: <load-balance/>.
	LoadBalance bool
}

// FilterAggregatePorts builds the filter for f, e.g. for
// AggregateFilter{Groups: []string{"Ag10"}, MemberGroups: true}:
//
//	<aggregateports xmlns="urn:fs:params:xml:ns:yang:aggregateports"><aggregateport><name>Ag10</name><max-members/><member-count/><load-balance/><min-links/><min-links-action/></aggregateport><member><name/><ap-number/></member></aggregateports>
//
// Names are content-match nodes in the order given, duplicates dropped. It
// never selects a group's member leaf-list or a member's lacp-status. An
// empty f gives "", which no read sends.
func FilterAggregatePorts(f AggregateFilter) string {
	var sb strings.Builder
	for _, g := range dedupe(f.Groups) {
		sb.WriteString("<aggregateport><name>" + escapeText(g) + "</name>" + selectGroup + "</aggregateport>")
	}
	if f.GroupNames {
		sb.WriteString("<aggregateport><name/></aggregateport>")
	}
	for _, m := range dedupe(f.Members) {
		sb.WriteString("<member><name>" + escapeText(m) + "</name>" + selectMember + "</member>")
	}
	if f.MemberGroups {
		sb.WriteString("<member><name/><ap-number/></member>")
	}
	if f.LoadBalance {
		sb.WriteString("<load-balance/>")
	}
	if sb.Len() == 0 {
		return ""
	}
	return `<aggregateports xmlns="` + NSAggregatePorts + `">` + sb.String() + "</aggregateports>"
}

// Selection nodes of a group and of a member, in YANG order.
const (
	selectGroup  = "<max-members/><member-count/><load-balance/><min-links/><min-links-action/>"
	selectMember = "<ap-number/><lacp-mode/>"
	selectLACP   = `<lacp xmlns="` + NSLACP + `"/>`
)

// FilterInterfaceLACP selects the FS lacp augment of each named port:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces"><interface><name>TF0/5</name><lacp xmlns="urn:fs:params:xml:ns:yang:lacp"/></interface></interfaces>
//
// The container holds only short-timeout on this switch (individual-port
// needs a feature it does not advertise), so it is selected whole.
func FilterInterfaceLACP(names ...string) string {
	return interfacesFilter(names, selectLACP)
}

// FilterLACP selects OpenConfig's LACP system priority (global) and the
// port priority of each named member port:
//
//	<lacp xmlns="http://openconfig.net/yang/lacp"><config><system-priority/></config><interfaces><interface><name>TF0/5</name><config><system-priority/></config></interface></interfaces></lacp>
//
// It never names a state container, nor the groups' entries. With neither
// global nor ports it returns "".
func FilterLACP(global bool, ports ...string) string {
	var sb strings.Builder
	if global {
		sb.WriteString(selectSystemPriority)
	}
	if ports = dedupe(ports); len(ports) > 0 {
		sb.WriteString("<interfaces>")
		for _, p := range ports {
			sb.WriteString("<interface><name>" + escapeText(p) + "</name>" + selectSystemPriority + "</interface>")
		}
		sb.WriteString("</interfaces>")
	}
	if sb.Len() == 0 {
		return ""
	}
	return `<lacp xmlns="` + NSOCLACP + `">` + sb.String() + "</lacp>"
}

const selectSystemPriority = "<config><system-priority/></config>"

// FilterInterfaceEnable selects the admin state of each named port:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces"><interface><name>TF0/5</name><enable/></interface></interfaces>
//
// A member's destroy reads it around the port's leaving, which shuts the
// port down on this switch.
func FilterInterfaceEnable(names ...string) string {
	return interfacesFilter(names, "<enable/>")
}

// FilterInterfaceEnableLACP selects each named port's admin state and FS
// lacp augment in one entry:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces"><interface><name>TF0/5</name><enable/><lacp xmlns="urn:fs:params:xml:ns:yang:lacp"/></interface></interfaces>
//
// the read before an LACP member's destroy.
func FilterInterfaceEnableLACP(names ...string) string {
	return interfacesFilter(names, "<enable/>"+selectLACP)
}

// ---------------------------------------------------------------------------
// Edits
// ---------------------------------------------------------------------------

// AggregatePortEdit describes a group's settings. A nil field is left alone.
type AggregatePortEdit struct {
	// Number is the group: 10 for Ag10 (1-255).
	Number int
	// LoadBalance is merged: one of LoadBalanceMethods.
	LoadBalance *string
	// MinLinks is merged: MinLinksMin-MinLinksMax.
	MinLinks *uint32
	// MinLinksAction: "shutdown" is merged, "" removes the leaf.
	MinLinksAction *string
}

// EditAggregatePort creates or changes a group, in one entry with a merge
// (it creates the entry if it does not exist):
//
//	<aggregateports xmlns="urn:fs:params:xml:ns:yang:aggregateports" xmlns:nc="…"><aggregateport nc:operation="merge"><name>Ag10</name><load-balance>src-dst-ip</load-balance><min-links>2</min-links><min-links-action>shutdown</min-links-action></aggregateport></aggregateports>
//
// Clearing the minimum-links action writes <min-links-action
// nc:operation="remove"/>. It never writes max-members, member-count or the
// member leaf-list. FSOS creates the interface Ag<N> from the entry; the
// caller verifies it in the read-back.
func EditAggregatePort(e AggregatePortEdit) (string, error) {
	name, err := aggregateName("EditAggregatePort", e.Number)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString(aggregateEditOpen + `<aggregateport nc:operation="` + OpMerge + `"><name>` + name + "</name>")
	if e.LoadBalance != nil {
		if !IsLoadBalanceMethod(*e.LoadBalance) {
			return "", fmt.Errorf("fsmodel: EditAggregatePort %s: load balancing %q cannot be written: only %s", name, *e.LoadBalance, strings.Join(quoted(LoadBalanceMethods()), ", "))
		}
		sb.WriteString("<load-balance>" + *e.LoadBalance + "</load-balance>")
	}
	if e.MinLinks != nil {
		if *e.MinLinks < MinLinksMin || *e.MinLinks > MinLinksMax {
			return "", fmt.Errorf("fsmodel: EditAggregatePort %s: min-links %d is outside %d-%d", name, *e.MinLinks, MinLinksMin, MinLinksMax)
		}
		sb.WriteString("<min-links>" + strconv.FormatUint(uint64(*e.MinLinks), 10) + "</min-links>")
	}
	if e.MinLinksAction != nil {
		switch *e.MinLinksAction {
		case MinLinksActionShutdown:
			sb.WriteString("<min-links-action>" + MinLinksActionShutdown + "</min-links-action>")
		case "":
			sb.WriteString(`<min-links-action nc:operation="` + OpRemove + `"/>`)
		default:
			return "", fmt.Errorf("fsmodel: EditAggregatePort %s: min-links-action %q cannot be written: only %q", name, *e.MinLinksAction, MinLinksActionShutdown)
		}
	}
	sb.WriteString("</aggregateport>" + aggregateEditClose)
	return sb.String(), nil
}

// EditAggregatePortDelete deletes a group's entry:
//
//	<aggregateports xmlns="urn:fs:params:xml:ns:yang:aggregateports" xmlns:nc="…"><aggregateport nc:operation="delete"><name>Ag10</name></aggregateport></aggregateports>
//
// The caller first checks that no port is still in the group.
func EditAggregatePortDelete(number int) (string, error) {
	name, err := aggregateName("EditAggregatePortDelete", number)
	if err != nil {
		return "", err
	}
	return aggregateEditOpen + `<aggregateport nc:operation="` + OpDelete + `"><name>` + name + "</name></aggregateport>" + aggregateEditClose, nil
}

// MemberEdit describes one member port's aggregation settings, all written
// in one edit and one confirmed commit. A nil field is left
// alone.
type MemberEdit struct {
	// Name is the port, "TF0/5".
	Name string
	// AggregatePort is the group (1-255), written with Mode as the FS member
	// entry. 0 leaves the entry alone: an update of ShortTimeout or
	// PortPriority only.
	AggregatePort int
	// Mode is "active", "passive" (FS lacp-mode) or "static" (none).
	Mode string
	// ShortTimeout is merged in the FS lacp augment. Only with an LACP mode.
	ShortTimeout *bool
	// PortPriority is merged in OpenConfig's entry for the port
	// (lacp/interfaces/interface[name]/config/system-priority, this
	// switch's place for it). Only with an LACP mode.
	PortPriority *uint32
}

// EditAggregateMember builds the edit for e: up to three top-level elements,
// in this order:
//
//	<aggregateports xmlns="urn:fs:params:xml:ns:yang:aggregateports" xmlns:nc="…"><member nc:operation="merge"><name>TF0/5</name><ap-number>10</ap-number><lacp-mode>active</lacp-mode></member></aggregateports>
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces" xmlns:nc="…"><interface><name>TF0/5</name><lacp xmlns="urn:fs:params:xml:ns:yang:lacp"><short-timeout nc:operation="merge">true</short-timeout></lacp></interface></interfaces>
//	<lacp xmlns="http://openconfig.net/yang/lacp" xmlns:nc="…"><interfaces><interface><name>TF0/5</name><config><system-priority nc:operation="merge">4096</system-priority></config></interface></interfaces></lacp>
//
// A static member's entry has no lacp-mode. Each part is there only when its
// field is set, so an OpenConfig refusal never blocks a member that does not
// set a port priority. It returns an error for an
// empty or unwritable name, a group outside 1-255, an unknown mode, a short
// timeout or port priority with mode "static", or nothing to change.
func EditAggregateMember(e MemberEdit) (string, error) {
	if err := checkEditName("EditAggregateMember", e.Name); err != nil {
		return "", err
	}
	if e.AggregatePort == 0 && e.ShortTimeout == nil && e.PortPriority == nil {
		return "", fmt.Errorf("fsmodel: EditAggregateMember %q: nothing to change", e.Name)
	}
	var sb strings.Builder
	if e.AggregatePort != 0 {
		group, err := aggregateName("EditAggregateMember", e.AggregatePort)
		if err != nil {
			return "", err
		}
		sb.WriteString(aggregateEditOpen + `<member nc:operation="` + OpMerge + `"><name>` + escapeText(e.Name) + "</name><ap-number>" +
			strconv.Itoa(e.AggregatePort) + "</ap-number>")
		switch e.Mode {
		case LACPModeActive, LACPModePassive:
			sb.WriteString("<lacp-mode>" + e.Mode + "</lacp-mode>")
		case LACPModeStatic:
			if e.ShortTimeout != nil || e.PortPriority != nil {
				return "", fmt.Errorf("fsmodel: EditAggregateMember %q: a static member of %s has no LACP settings (short timeout, port priority)", e.Name, group)
			}
		default:
			return "", fmt.Errorf("fsmodel: EditAggregateMember %q: mode %q: only %s", e.Name, e.Mode, strings.Join(quoted(LACPModes()), ", "))
		}
		sb.WriteString("</member>" + aggregateEditClose)
	}
	if e.ShortTimeout != nil {
		sb.WriteString(interfaceEditOpen(e.Name) + `<lacp xmlns="` + NSLACP + `"><short-timeout nc:operation="` + OpMerge + `">` +
			strconv.FormatBool(*e.ShortTimeout) + "</short-timeout></lacp>" + interfaceEditClose)
	}
	if e.PortPriority != nil {
		if *e.PortPriority > MaxLACPPriority {
			return "", fmt.Errorf("fsmodel: EditAggregateMember %q: port priority %d is outside 0-%d", e.Name, *e.PortPriority, MaxLACPPriority)
		}
		sb.WriteString(ocLACPEditOpen + "<interfaces><interface><name>" + escapeText(e.Name) + `</name><config><system-priority nc:operation="` + OpMerge + `">` +
			strconv.FormatUint(uint64(*e.PortPriority), 10) + "</system-priority></config></interface></interfaces>" + ocLACPEditClose)
	}
	return sb.String(), nil
}

// EditAggregateMemberLeave takes a port out of its group: the FS member
// entry deleted by its name alone:
//
//	<aggregateports xmlns="urn:fs:params:xml:ns:yang:aggregateports" xmlns:nc="…"><member nc:operation="delete"><name>TF0/5</name></member></aggregateports>
//
// The switch accepts it for static and LACP members alike. The edit carries
// nothing else: the switch refuses the commit when the same edit also
// removes the port's short-timeout, or only the member entry's ap-number,
// so the member resource resets the LACP settings in a commit of their own
// first. It names no group and no VLAN. The port then has the switch's
// defaults (access in VLAN 1, the default MTU), keeps its description,
// speed and short timeout, and comes out shut down.
func EditAggregateMemberLeave(name string) (string, error) {
	if err := checkEditName("EditAggregateMemberLeave", name); err != nil {
		return "", err
	}
	return aggregateEditOpen + `<member nc:operation="` + OpDelete + `"><name>` + escapeText(name) + "</name></member>" + aggregateEditClose, nil
}

// LACPGlobalEdit describes the switch-wide settings. A nil field is left
// alone.
type LACPGlobalEdit struct {
	// SystemPriority is merged in OpenConfig's lacp/config/system-priority.
	SystemPriority *uint32
	// LoadBalance: a method is merged in the FS global load-balance; ""
	// removes it, so the switch shows its default, "enhanced profile".
	LoadBalance *string
}

// EditLACPGlobal builds:
//
//	<aggregateports xmlns="urn:fs:params:xml:ns:yang:aggregateports" xmlns:nc="…"><load-balance nc:operation="merge">dst-mac</load-balance></aggregateports><lacp xmlns="http://openconfig.net/yang/lacp" xmlns:nc="…"><config><system-priority nc:operation="merge">4096</system-priority></config></lacp>
//
// each part only when its field is set.
func EditLACPGlobal(e LACPGlobalEdit) (string, error) {
	if e.SystemPriority == nil && e.LoadBalance == nil {
		return "", fmt.Errorf("fsmodel: EditLACPGlobal: nothing to change")
	}
	var sb strings.Builder
	if e.LoadBalance != nil {
		switch {
		case *e.LoadBalance == "":
			sb.WriteString(aggregateEditOpen + `<load-balance nc:operation="` + OpRemove + `"/>` + aggregateEditClose)
		case IsLoadBalanceMethod(*e.LoadBalance):
			sb.WriteString(aggregateEditOpen + `<load-balance nc:operation="` + OpMerge + `">` + *e.LoadBalance + "</load-balance>" + aggregateEditClose)
		default:
			return "", fmt.Errorf("fsmodel: EditLACPGlobal: load balancing %q cannot be written: only %s", *e.LoadBalance, strings.Join(quoted(LoadBalanceMethods()), ", "))
		}
	}
	if e.SystemPriority != nil {
		if *e.SystemPriority > MaxLACPPriority {
			return "", fmt.Errorf("fsmodel: EditLACPGlobal: system priority %d is outside 0-%d", *e.SystemPriority, MaxLACPPriority)
		}
		sb.WriteString(ocLACPEditOpen + `<config><system-priority nc:operation="` + OpMerge + `">` + strconv.FormatUint(uint64(*e.SystemPriority), 10) +
			"</system-priority></config>" + ocLACPEditClose)
	}
	return sb.String(), nil
}

// The fixed parts of the aggregation edits.
const (
	aggregateEditOpen  = `<aggregateports xmlns="` + NSAggregatePorts + `"` + ncDecl + `>`
	aggregateEditClose = "</aggregateports>"
	ocLACPEditOpen     = `<lacp xmlns="` + NSOCLACP + `"` + ncDecl + `>`
	ocLACPEditClose    = "</lacp>"
)

// aggregateName returns "Ag<n>" for a group number in 1-255.
func aggregateName(builder string, n int) (string, error) {
	if n < 1 || n > 255 {
		return "", fmt.Errorf("fsmodel: %s: aggregate port %d is outside 1-255", builder, n)
	}
	return "Ag" + strconv.Itoa(n), nil
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

// AggregatePort returns the group with exactly this name. Like Interface,
// the pointer refers to the entry inside d.AggregatePorts.
func (d *Data) AggregatePort(name string) (*AggregatePort, bool) {
	if d == nil {
		return nil, false
	}
	for i := range d.AggregatePorts {
		if d.AggregatePorts[i].Name == name {
			return &d.AggregatePorts[i], true
		}
	}
	return nil, false
}

// AggregateMember returns the member entry with exactly this name.
func (d *Data) AggregateMember(name string) (*AggregateMember, bool) {
	if d == nil {
		return nil, false
	}
	for i := range d.AggregateMembers {
		if d.AggregateMembers[i].Name == name {
			return &d.AggregateMembers[i], true
		}
	}
	return nil, false
}

// LACPInterface returns OpenConfig's LACP entry with exactly this name.
func (d *Data) LACPInterface(name string) (*LACPInterface, bool) {
	if d == nil {
		return nil, false
	}
	for i := range d.LACPInterfaces {
		if d.LACPInterfaces[i].Name == name {
			return &d.LACPInterfaces[i], true
		}
	}
	return nil, false
}

// MembersOf returns the names of the member entries whose ap-number is n,
// in reply order.
func (d *Data) MembersOf(n int) []string {
	if d == nil {
		return nil
	}
	var out []string
	for _, m := range d.AggregateMembers {
		if m.APNumber != nil && int64(*m.APNumber) == int64(n) {
			out = append(out, m.Name)
		}
	}
	return out
}

// aggregatePorts parses /aggregateports.
func (p *dataParser) aggregatePorts(n *node) error {
	groups, members := 0, 0
	for _, c := range n.elements() {
		switch {
		case c.is(NSAggregatePorts, "aggregateport"):
			groups++
			if err := p.aggregatePort(c, groups); err != nil {
				return err
			}
		case c.is(NSAggregatePorts, "member"):
			members++
			if err := p.aggregateMember(c, members); err != nil {
				return err
			}
		case c.is(NSAggregatePorts, "load-balance"):
			v, err := stringLeaf(c, "aggregateports", p.apGlobalSeen)
			if err != nil {
				return err
			}
			p.d.AggregateLoadBalance = v
		}
	}
	return nil
}

func (p *dataParser) aggregatePort(n *node, idx int) error {
	name, err := keyText(n, NSAggregatePorts, "name", fmt.Sprintf("aggregateports/aggregateport[#%d]", idx))
	if err != nil {
		return err
	}
	path := "aggregateports/aggregateport[" + name + "]"
	if p.apSeen[name] {
		return pathErr(path, "the aggregate port appears more than once")
	}
	p.apSeen[name] = true
	g := AggregatePort{Name: name}
	seen := make(map[string]bool)
	for _, c := range n.elements() {
		var err error
		switch {
		case c.is(NSAggregatePorts, "max-members"):
			g.MaxMembers, err = uint32Leaf(c, path, seen)
		case c.is(NSAggregatePorts, "member-count"):
			g.MemberCount, err = uint32Leaf(c, path, seen)
		case c.is(NSAggregatePorts, "load-balance"):
			g.LoadBalance, err = stringLeaf(c, path, seen)
		case c.is(NSAggregatePorts, "min-links"):
			g.MinLinks, err = uint32Leaf(c, path, seen)
		case c.is(NSAggregatePorts, "min-links-action"):
			g.MinLinksAction, err = trimmedLeaf(c, path, seen)
		}
		if err != nil {
			return err
		}
	}
	p.d.AggregatePorts = append(p.d.AggregatePorts, g)
	return nil
}

func (p *dataParser) aggregateMember(n *node, idx int) error {
	name, err := keyText(n, NSAggregatePorts, "name", fmt.Sprintf("aggregateports/member[#%d]", idx))
	if err != nil {
		return err
	}
	path := "aggregateports/member[" + name + "]"
	if p.memberSeen[name] {
		return pathErr(path, "the member appears more than once")
	}
	p.memberSeen[name] = true
	m := AggregateMember{Name: name}
	seen := make(map[string]bool)
	for _, c := range n.elements() {
		var err error
		switch {
		case c.is(NSAggregatePorts, "ap-number"):
			m.APNumber, err = uint32Leaf(c, path, seen)
		case c.is(NSAggregatePorts, "lacp-mode"):
			m.LACPMode, err = trimmedLeaf(c, path, seen)
		case c.is(NSAggregatePorts, "lacp-status"):
			m.LACPStatus, err = trimmedLeaf(c, path, seen)
		}
		if err != nil {
			return err
		}
	}
	// A port is a member only with a group. Asked for one member by name,
	// FSOS answers with the name alone when the port is in no group: that
	// is not a membership.
	if m.APNumber == nil || *m.APNumber == 0 {
		return nil
	}
	p.d.AggregateMembers = append(p.d.AggregateMembers, m)
	return nil
}

// parseInterfaceLACP parses the FS lacp augment of one interface.
func parseInterfaceLACP(n *node, path string) (*InterfaceLACP, error) {
	l := &InterfaceLACP{}
	seen := make(map[string]bool)
	for _, c := range n.elements() {
		if c.is(NSLACP, "short-timeout") {
			v, err := boolLeaf(c, path, seen)
			if err != nil {
				return nil, err
			}
			l.ShortTimeout = v
		}
	}
	return l, nil
}

// ocLACP parses OpenConfig's /lacp: config/system-priority and each
// interface's name and config. State, members and counters are skipped.
func (p *dataParser) ocLACP(n *node) error {
	for _, c := range n.elements() {
		switch {
		case c.is(NSOCLACP, "config"):
			if err := once(c, "oc-lacp:lacp", p.ocLACPSeen); err != nil {
				return err
			}
			seen := make(map[string]bool)
			for _, l := range c.elements() {
				if l.is(NSOCLACP, "system-priority") {
					v, err := uint16Leaf(l, "oc-lacp:lacp/config", seen)
					if err != nil {
						return err
					}
					p.d.LACPSystemPriority = v
				}
			}
		case c.is(NSOCLACP, "interfaces"):
			idx := 0
			for _, itf := range c.elements() {
				if !itf.is(NSOCLACP, "interface") {
					continue
				}
				idx++
				if err := p.ocLACPInterface(itf, idx); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (p *dataParser) ocLACPInterface(n *node, idx int) error {
	name, err := keyText(n, NSOCLACP, "name", fmt.Sprintf("oc-lacp:lacp/interfaces/interface[#%d]", idx))
	if err != nil {
		return err
	}
	path := "oc-lacp:lacp/interfaces/interface[" + name + "]"
	if p.ocLACPIfSeen[name] {
		return pathErr(path, "the interface appears more than once")
	}
	p.ocLACPIfSeen[name] = true
	li := LACPInterface{Name: name}
	seen := make(map[string]bool)
	for _, c := range n.elements() {
		if !c.is(NSOCLACP, "config") {
			continue // state and members: never used
		}
		if err := once(c, path, seen); err != nil {
			return err
		}
		cfgPath := path + "/config"
		leaves := make(map[string]bool)
		for _, l := range c.elements() {
			var err error
			switch {
			case l.is(NSOCLACP, "interval"):
				li.Interval, err = trimmedLeaf(l, cfgPath, leaves)
			case l.is(NSOCLACP, "lacp-mode"):
				li.LACPMode, err = trimmedLeaf(l, cfgPath, leaves)
			case l.is(NSOCLACP, "system-priority"):
				li.SystemPriority, err = uint16Leaf(l, cfgPath, leaves)
			}
			if err != nil {
				return err
			}
		}
	}
	p.d.LACPInterfaces = append(p.d.LACPInterfaces, li)
	return nil
}

// trimmedLeaf is stringLeaf with XML whitespace trimmed: for enumerations
// and identities ("active", "shutdown", "FAST"), not for free text.
func trimmedLeaf(n *node, parent string, seen map[string]bool) (*string, error) {
	v, err := stringLeaf(n, parent, seen)
	if err != nil {
		return nil, err
	}
	t := strings.Trim(*v, xmlSpace)
	return &t, nil
}

// uint16Leaf parses a YANG uint16 leaf (OpenConfig's priorities).
func uint16Leaf(n *node, parent string, seen map[string]bool) (*uint32, error) {
	if err := once(n, parent, seen); err != nil {
		return nil, err
	}
	raw, err := leafText(n, parent)
	if err != nil {
		return nil, err
	}
	v, err := parseUint(raw, 16, parent+"/"+n.name.Local)
	if err != nil {
		return nil, err
	}
	u := uint32(v)
	return &u, nil
}
