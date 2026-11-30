package fsmodel

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/normalize"
)

// Edit builders. Each returns the BODY of the <config> element of an
// <edit-config> (RFC 6241, section 7.2), with an explicit NETCONF
// "operation" attribute on every node that changes:
//
//   - "merge"  to set a value
//   - "delete" to delete a VLAN entry (fails if it does not exist)
//   - "remove" to remove a leaf (no error if it is already absent)
//
// "replace" is never produced: FS documents it as silently treated as merge.
// "create" is never produced either.
//
// Format: the top element carries the module's default namespace and
// xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0"; the attribute is
// written nc:operation="…". No XML declaration, no whitespace between
// elements; text is XML-escaped. Example (EditVLANMerge(100, "servers")):
//
//	<bridge xmlns="urn:fs:params:xml:ns:yang:bridge" xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0"><vlan><entry nc:operation="merge"><id>100</id><name>servers</name></entry></vlan></bridge>
//
// These builders do NOT check the policy. The netconf package runs
// sandbox.Policy.CheckEditConfig on the final XML before sending it.
//
// Text that XML cannot carry at all (NUL, most control characters, invalid
// UTF-8) is an error in the builders that return one (EditInterface,
// EditSwport). EditVLANMerge has no error return: such characters in a
// name are replaced with U+FFFD, so the read-back after the write shows a
// different name and the change fails verification.

// Operation values for the nc:operation attribute.
const (
	OpMerge  = "merge"
	OpDelete = "delete"
	OpRemove = "remove"
)

// EditVLANMerge sets VLAN id, and its name if name is non-nil:
// <entry nc:operation="merge"><id>N</id>[<name>…</name>]</entry>.
// It creates the VLAN if it does not exist. The caller validates id and name.
func EditVLANMerge(id int, name *string) string {
	var sb strings.Builder
	sb.WriteString(bridgeEditOpen)
	sb.WriteString(`<entry nc:operation="` + OpMerge + `"><id>`)
	sb.WriteString(strconv.Itoa(id))
	sb.WriteString("</id>")
	if name != nil {
		sb.WriteString("<name>")
		sb.WriteString(escapeText(*name))
		sb.WriteString("</name>")
	}
	sb.WriteString("</entry>")
	sb.WriteString(bridgeEditClose)
	return sb.String()
}

// EditVLANDelete deletes VLAN id: <entry nc:operation="delete"><id>N</id></entry>.
func EditVLANDelete(id int) string {
	return bridgeEditOpen + `<entry nc:operation="` + OpDelete + `"><id>` + strconv.Itoa(id) + "</id></entry>" + bridgeEditClose
}

// InterfaceEdit describes a change to the basic leaves of one interface.
// A nil field is left alone (not mentioned in the XML).
type InterfaceEdit struct {
	Name string
	// Description: nil leaves it alone; a pointer to "" removes the leaf
	// (<description nc:operation="remove"/>), which is how the switch
	// represents an empty description; any other value is merged.
	Description *string
	// Enable: nil leaves it alone; otherwise <enable nc:operation="merge">true|false</enable>.
	Enable *bool
	// MTU: nil leaves it alone; otherwise <mtu nc:operation="merge">N</mtu>.
	// It is never removed (what that does on the switch is not known). The
	// caller checks the range (sandbox.CheckMTU).
	MTU *uint32
}

// EditInterface builds the edit for e:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces" xmlns:nc="…"><interface><name>TF0/5</name><description nc:operation="merge">x</description><enable nc:operation="merge">true</enable></interface></interfaces>
//
// The interface element itself carries no operation (an interface can never
// be created or deleted by the provider). It returns an error if Name is
// empty or if all fields are nil (an edit that changes nothing).
func EditInterface(e InterfaceEdit) (string, error) {
	if err := checkEditName("EditInterface", e.Name); err != nil {
		return "", err
	}
	if e.Description == nil && e.Enable == nil && e.MTU == nil {
		return "", fmt.Errorf("fsmodel: EditInterface %q: nothing to change (Description, Enable and MTU are all nil)", e.Name)
	}
	var sb strings.Builder
	sb.WriteString(interfaceEditOpen(e.Name))
	switch {
	case e.Description == nil:
		// Left alone.
	case *e.Description == "":
		sb.WriteString(`<description nc:operation="` + OpRemove + `"/>`)
	default:
		if bad := invalidXMLChar(*e.Description); bad != "" {
			return "", fmt.Errorf("fsmodel: EditInterface %q: the description contains %s, which XML cannot carry; %s", e.Name, bad, removeCharHint)
		}
		sb.WriteString(`<description nc:operation="` + OpMerge + `">`)
		sb.WriteString(escapeText(*e.Description))
		sb.WriteString("</description>")
	}
	if e.Enable != nil {
		// strconv.FormatBool gives exactly "true" or "false", the YANG
		// boolean spellings.
		sb.WriteString(`<enable nc:operation="` + OpMerge + `">` + strconv.FormatBool(*e.Enable) + "</enable>")
	}
	if e.MTU != nil {
		sb.WriteString(`<mtu nc:operation="` + OpMerge + `">` + strconv.FormatUint(uint64(*e.MTU), 10) + "</mtu>")
	}
	sb.WriteString(interfaceEditClose)
	return sb.String(), nil
}

// SwportEdit describes a change to the bridge:swport leaves of one interface.
// A nil field is left alone.
type SwportEdit struct {
	Name string
	Mode *uint32
	PVID *uint32
	// TrunkAllowed is a trunk's whole allowed-VLAN list. It is written only
	// with Mode 2 (trunk) and a PVID (its native VLAN) in the same edit, as
	// the pair the switch itself reports: add-vlan the set, rmv-vlan its
	// complement in 1-4094.
	TrunkAllowed *normalize.VLANSet
}

// EditSwport builds:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces" xmlns:nc="…"><interface><name>TF0/5</name><swport xmlns="urn:fs:params:xml:ns:yang:bridge"><mode nc:operation="merge">1</mode><pvid nc:operation="merge">100</pvid></swport></interface></interfaces>
//
// and, with TrunkAllowed, a whole trunk in one edit:
//
//	…<swport xmlns="urn:fs:params:xml:ns:yang:bridge"><mode nc:operation="merge">2</mode><pvid nc:operation="merge">100</pvid><allow-vlan><add-vlan nc:operation="merge">100-102</add-vlan><rmv-vlan nc:operation="merge">1-99,103-4094</rmv-vlan></allow-vlan></swport>…
//
// Both lists are single entries in canonical form (normalize.VLANSet.String),
// which is how the switch reports them; a list longer than the 256-character
// limit of an entry is refused. A trunk for every VLAN has no complement,
// and is written as add-vlan "1-4094" alone, the way the switch reports a
// trunk without a list.
//
// Only "merge" is produced (EditSwportRemove returns a port to the
// defaults). It returns an error if Name is empty, if nothing is set, if
// TrunkAllowed comes without Mode 2 and a PVID, if TrunkAllowed is empty, or
// if a list does not fit in one leaf-list entry.
func EditSwport(e SwportEdit) (string, error) {
	if err := checkEditName("EditSwport", e.Name); err != nil {
		return "", err
	}
	if e.Mode == nil && e.PVID == nil && e.TrunkAllowed == nil {
		return "", fmt.Errorf("fsmodel: EditSwport %q: nothing to change (Mode, PVID and TrunkAllowed are all nil)", e.Name)
	}
	var add, rmv string
	if e.TrunkAllowed != nil {
		if e.Mode == nil || *e.Mode != SwportModeTrunk || e.PVID == nil {
			return "", fmt.Errorf("fsmodel: EditSwport %q: a trunk's allowed list is written only together with mode %d (trunk) and its native VLAN (pvid)", e.Name, SwportModeTrunk)
		}
		all, err := normalize.VLANRange(normalize.MinVLAN, normalize.MaxVLAN)
		if err != nil {
			return "", fmt.Errorf("fsmodel: EditSwport %q: %w", e.Name, err)
		}
		comp := all.Subtract(*e.TrunkAllowed)
		if e.TrunkAllowed.IsEmpty() {
			return "", fmt.Errorf("fsmodel: EditSwport %q: a trunk's allowed list must name some VLANs", e.Name)
		}
		add, rmv = e.TrunkAllowed.String(), comp.String()
		if len(add) > normalize.MaxLeafListEntryLength || len(rmv) > normalize.MaxLeafListEntryLength {
			return "", fmt.Errorf("fsmodel: EditSwport %q: the allowed list does not fit in one leaf-list entry of %d characters", e.Name, normalize.MaxLeafListEntryLength)
		}
	} else if e.Mode != nil && *e.Mode == SwportModeTrunk {
		return "", fmt.Errorf("fsmodel: EditSwport %q: mode %d (trunk) is written only together with its allowed list (TrunkAllowed)", e.Name, SwportModeTrunk)
	}
	var sb strings.Builder
	sb.WriteString(interfaceEditOpen(e.Name))
	sb.WriteString(`<swport xmlns="` + NSBridge + `">`)
	if e.Mode != nil {
		sb.WriteString(`<mode nc:operation="` + OpMerge + `">` + strconv.FormatUint(uint64(*e.Mode), 10) + "</mode>")
	}
	if e.PVID != nil {
		sb.WriteString(`<pvid nc:operation="` + OpMerge + `">` + strconv.FormatUint(uint64(*e.PVID), 10) + "</pvid>")
	}
	if e.TrunkAllowed != nil {
		sb.WriteString(`<allow-vlan><add-vlan nc:operation="` + OpMerge + `">` + add + `</add-vlan>`)
		if rmv != "" {
			sb.WriteString(`<rmv-vlan nc:operation="` + OpMerge + `">` + rmv + `</rmv-vlan>`)
		}
		sb.WriteString(`</allow-vlan>`)
	}
	sb.WriteString("</swport>")
	sb.WriteString(interfaceEditClose)
	return sb.String(), nil
}

// SwportDefaultMode and SwportDefaultPVID are the bridge YANG defaults of
// swport/mode (1, access) and swport/pvid (1), which the switch returns when
// they are not configured.
const (
	SwportDefaultMode uint32 = 1
	SwportDefaultPVID uint32 = 1
)

// EditSwportRemove builds the edit that returns a port's switchport mode and
// VLAN to the switch's defaults:
//
//	<interfaces xmlns="urn:fs:params:xml:ns:yang:interfaces" xmlns:nc="…"><interface><name>TF0/5</name><swport xmlns="urn:fs:params:xml:ns:yang:bridge"><mode nc:operation="remove"/><pvid nc:operation="remove"/></swport></interface></interfaces>
//
// It names no VLAN. "remove" rather than "delete": it succeeds when a leaf
// is already absent (RFC 6241 section 7.2). The caller verifies that the
// switch then shows the defaults.
func EditSwportRemove(name string) (string, error) {
	if err := checkEditName("EditSwportRemove", name); err != nil {
		return "", err
	}
	return interfaceEditOpen(name) + `<swport xmlns="` + NSBridge + `">` +
		`<mode nc:operation="` + OpRemove + `"/><pvid nc:operation="` + OpRemove + `"/></swport>` + interfaceEditClose, nil
}

// The fixed parts of every edit. Each top element declares the module's
// default namespace and the nc prefix used by the operation attributes.
const (
	ncDecl          = ` xmlns:nc="` + NSNetconf + `"`
	bridgeEditOpen  = `<bridge xmlns="` + NSBridge + `"` + ncDecl + `><vlan>`
	bridgeEditClose = "</vlan></bridge>"

	interfaceEditClose = "</interface></interfaces>"
)

// interfaceEditOpen starts an /interfaces edit for one interface, up to and
// including its <name> key. The caller has checked the name.
func interfaceEditOpen(name string) string {
	return `<interfaces xmlns="` + NSInterfaces + `"` + ncDecl + `><interface><name>` + escapeText(name) + "</name>"
}

// checkEditName rejects an interface name that cannot identify a port: empty
// (an edit without a key is meaningless), or containing a character that XML
// cannot carry (it would be sent as U+FFFD, i.e. as a different name).
func checkEditName(builder, name string) error {
	if name == "" {
		return fmt.Errorf("fsmodel: %s: empty interface name", builder)
	}
	if bad := invalidXMLChar(name); bad != "" {
		return fmt.Errorf("fsmodel: %s %q: the interface name contains %s, which XML cannot carry; %s", builder, name, bad, removeCharHint)
	}
	return nil
}

// removeCharHint ends the "XML cannot carry" errors, which reach the
// Terraform user verbatim, with what to do about it.
const removeCharHint = "remove it (XML 1.0 allows no character below U+0020 other than tab, line feed and carriage return, " +
	"no U+FFFE or U+FFFF, and only valid UTF-8)"
