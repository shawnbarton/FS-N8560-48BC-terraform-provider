package fsmodel

import (
	"strconv"
	"strings"
)

// Filter builders. Each returns the BODY of a subtree filter, i.e. what goes
// inside <filter type="subtree">…</filter> (RFC 6241, section 6). Every
// filter names exactly the leaves needed: never a whole interface, never a
// whole container. An unfiltered read returns every interface with all its
// augments, OSPF keys included, and can keep the switch busy long enough to
// leave the session stuck.
//
// Output format: no XML declaration, no whitespace between elements, empty
// selection nodes written as self-closing tags (<description/>), namespace
// declared with a default xmlns on the top element and again on <swport>
// (which is in the bridge namespace). Text is XML-escaped.
//
// Names passed in are used verbatim as content-match nodes. These builders do
// NOT check the policy; the caller does, and the netconf package checks the
// final XML again before sending.
//
// When several names (or IDs) are given, the filter contains one sibling
// <interface> (or <entry>) per name, in the order given; duplicates are
// dropped. With no names, the filter selects every interface (or VLAN).
//
// Edge cases (the builders have no error return, so they are documented here):
//   - An empty name cannot be a content-match node: <name></name> is the same
//     as <name/>, a selection node that matches EVERY interface. Callers must
//     reject empty names.
//   - A name containing a character that XML cannot carry (NUL, most control
//     characters, invalid UTF-8) is sent with U+FFFD in its place, which
//     matches no real interface.

// FilterInterfaceNames selects the name of every interface:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces"><interface><name/></interface></interfaces>
func FilterInterfaceNames() string {
	return interfacesFilter(nil, "")
}

// FilterInterfaceBasics selects name, description, enable and mtu. With one
// name:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces"><interface><name>TF0/5</name><description/><enable/><mtu/></interface></interfaces>
//
// With no names, <name/> is a selection node: every interface.
func FilterInterfaceBasics(names ...string) string {
	return interfacesFilter(names, selectBasics)
}

// FilterInterfaceSwport selects name and the whole bridge:swport container.
// With one name:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces"><interface><name>TF0/5</name><swport xmlns="urn:fs:params:xml:ns:yang:bridge"/></interface></interfaces>
//
// With no names, every interface.
func FilterInterfaceSwport(names ...string) string {
	return interfacesFilter(names, selectSwport)
}

// FilterInterfaceAll selects, for the given interfaces, everything the
// provider manages on a port in ONE read: name, description, enable, mtu and
// swport: the union of FilterInterfaceBasics and FilterInterfaceSwport.
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces"><interface><name>TF0/5</name><description/><enable/><mtu/><swport xmlns="urn:fs:params:xml:ns:yang:bridge"/></interface></interfaces>
func FilterInterfaceAll(names ...string) string {
	return interfacesFilter(names, selectBasics+selectSwport)
}

// FilterVLANs selects id and name of VLAN entries. With no IDs:
//
//	<bridge xmlns="urn:fs:params:xml:ns:yang:bridge"><vlan><entry><id/><name/></entry></vlan></bridge>
//
// With IDs, each entry is <entry><id>100</id><name/></entry> (id as a
// content-match node). <bridge><vlan/></bridge>, every VLAN with all its
// configuration, deliberately has no builder: the provider reads only id and
// name, and the netconf read guard rejects it.
func FilterVLANs(ids ...int) string {
	var sb strings.Builder
	sb.WriteString(`<bridge xmlns="` + NSBridge + `"><vlan>`)
	ids = dedupe(ids)
	if len(ids) == 0 {
		sb.WriteString("<entry><id/><name/></entry>")
	}
	for _, id := range ids {
		sb.WriteString("<entry><id>")
		sb.WriteString(strconv.Itoa(id))
		sb.WriteString("</id><name/></entry>")
	}
	sb.WriteString("</vlan></bridge>")
	return sb.String()
}

// FilterNetconfState selects the sessions and datastores (with their locks)
// from ietf-netconf-monitoring, for the check at every session open:
//
//	<netconf-state xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"><sessions/><datastores/></netconf-state>
//
// It is sent with <get>, not <get-config>, because netconf-state is state
// data.
func FilterNetconfState() string {
	return `<netconf-state xmlns="` + NSMonitoring + `"><sessions/><datastores/></netconf-state>`
}

// Selection nodes that follow <name> inside <interface>.
const (
	selectBasics = "<description/><enable/><mtu/>"
	selectSwport = `<swport xmlns="` + NSBridge + `"/>`
)

// interfacesFilter builds an /interfaces filter with one <interface> per
// name (or one with a <name/> selection node if there are no names), each
// followed by the given selection nodes.
func interfacesFilter(names []string, selection string) string {
	// strings.Builder appends without copying the whole string each time.
	var sb strings.Builder
	sb.WriteString(`<interfaces xmlns="` + NSInterfaces + `">`)
	names = dedupe(names)
	if len(names) == 0 {
		sb.WriteString("<interface><name/>" + selection + "</interface>")
	}
	for _, n := range names {
		sb.WriteString("<interface><name>")
		sb.WriteString(escapeText(n))
		sb.WriteString("</name>")
		sb.WriteString(selection)
		sb.WriteString("</interface>")
	}
	sb.WriteString("</interfaces>")
	return sb.String()
}

// dedupe returns the values in their first-seen order with later duplicates
// dropped. The input is not modified. "comparable" lets it work for both
// strings and ints (a Go generic type parameter).
func dedupe[T comparable](in []T) []T {
	seen := make(map[T]bool, len(in))
	out := make([]T, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
