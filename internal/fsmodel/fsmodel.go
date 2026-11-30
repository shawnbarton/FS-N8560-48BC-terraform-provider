// Package fsmodel is the XML layer for the small subset of the FS native YANG
// models the provider uses:
//
//   - FS "interfaces" (urn:fs:params:xml:ns:yang:interfaces, revision 2023-04-26):
//     /interfaces/interface[name]/{description, enable, mtu}
//   - FS "bridge" (urn:fs:params:xml:ns:yang:bridge, revision 2023-07-05):
//     /bridge/vlan/entry[id]/{id, name} and the augment
//     /interfaces/interface/swport/{mode, pvid, allow-vlan/{add-vlan, rmv-vlan}}
//   - ietf-netconf-monitoring /netconf-state/{sessions, datastores}, read at
//     every session open.
//   - one OpenConfig leaf, /oc-if:interfaces/interface[name]/oc-eth:ethernet/
//     config/port-speed, the only writable speed over NETCONF (openconfig.go).
//   - link aggregation (aggregate.go): FS "aggregateports" (the
//     groups, their member ports and the global load balancing), the FS
//     "lacp" augment /interfaces/interface/lacp/short-timeout, and
//     OpenConfig's /lacp/config/system-priority and
//     /lacp/interfaces/interface[name]/config/system-priority (a member's
//     port priority on this switch).
//
// It has three parts:
//
//   - parsing of <data> replies into Go structs (parse.go)
//   - filter builders: the subtree filters the provider sends (filter.go)
//   - edit builders: the <config> bodies of <edit-config>, with explicit
//     NETCONF operation attributes (edit.go)
//
// plus XML canonicalisation, which compares XML documents (canonical.go).
//
// Element names come ONLY from the YANG files the switch serves and from
// RFC 6241, never from the FS configuration guide, whose XML examples contain
// find-and-replace artefacts.
package fsmodel

import "fmt"

// XML namespaces, confirmed in the YANG files served by the switch.
const (
	NSInterfaces = "urn:fs:params:xml:ns:yang:interfaces"
	NSBridge     = "urn:fs:params:xml:ns:yang:bridge"
	// NSNetconf is the NETCONF base namespace (RFC 6241). The edit-config
	// "operation" attribute lives in this namespace.
	NSNetconf = "urn:ietf:params:xml:ns:netconf:base:1.0"
	// NSMonitoring is ietf-netconf-monitoring (RFC 6022).
	NSMonitoring = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
)

// Switchport mode codes: bridge YANG typedef swport-mode.
// The leaf itself is a plain uint32 1..8.
const (
	SwportModeAccess      uint32 = 1 // SP_MODE_ACCESS
	SwportModeTrunk       uint32 = 2 // SP_MODE_TRUNK
	SwportModeHost        uint32 = 3 // SP_MODE_HOST
	SwportModePromiscuous uint32 = 4 // SP_MODE_PROMISCUOUS
	SwportModeTunnel      uint32 = 5 // SP_MODE_TUNNEL
	SwportModeUplink      uint32 = 6 // SP_MODE_UPLINK
	SwportModeHybrid      uint32 = 7 // SP_MODE_HYBRID
	SwportModePTrunk      uint32 = 8 // SP_MODE_PTRUNK
)

// VLAN mode codes: bridge YANG typedef vlan-mode. The switch uses only
// STATIC_VLAN (1) for the VLANs it lists. The provider never reads or writes
// VLAN mode.
const VLANModeStatic uint32 = 1

// SwportModeName maps a mode code to the provider's attribute value:
// 1 -> "access", 2 -> "trunk", anything else -> "other(N)" (the provider
// reads the other codes but never writes them).
func SwportModeName(code uint32) string {
	switch code {
	case SwportModeAccess:
		return "access"
	case SwportModeTrunk:
		return "trunk"
	default:
		return fmt.Sprintf("other(%d)", code)
	}
}

// SwportModeCode maps "access" -> 1 and "trunk" -> 2. Any other input,
// including "other(N)", is an error: the provider only ever writes these two.
//
// The match is exact (case-sensitive, no trimming): "Access" or " trunk" is
// an error, not a guess.
func SwportModeCode(name string) (uint32, error) {
	switch name {
	case "access":
		return SwportModeAccess, nil
	case "trunk":
		return SwportModeTrunk, nil
	default:
		return 0, fmt.Errorf("fsmodel: switchport mode %q cannot be written: only \"access\" and \"trunk\" are supported", name)
	}
}

// VLANNameMinLength and VLANNameMaxLength are the YANG length limits of
// /bridge/vlan/entry/name (`length "1..64"`). Which characters the switch
// allows is not documented.
const (
	VLANNameMinLength = 1
	VLANNameMaxLength = 64
)

// DefaultVLANName is the name the switch gives a VLAN without a name of its
// own: VLAN 1 reads "VLAN0001", VLAN 100 created without a name reads
// "VLAN0100", and VLAN 1 renamed back to "VLAN0001" shows no name line. The
// provider itself treats the name as Optional+Computed and never relies on
// this format.
func DefaultVLANName(id int) string {
	// %04d: decimal, zero-padded to at least four digits.
	return fmt.Sprintf("VLAN%04d", id)
}
