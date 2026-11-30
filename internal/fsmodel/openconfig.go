package fsmodel

import (
	"fmt"
	"slices"
	"strings"
)

// OpenConfig port speed. The provider uses exactly one OpenConfig leaf for a
// port's speed:
//
//	/oc-if:interfaces/interface[name]/oc-eth:ethernet/config/port-speed
//
// FS's own models have speed only as read-only state, and this switch serves
// OpenConfig alongside them. Everything else of a port stays on the FS
// models. The interface names are FS's short names ("TF0/5"), the same as in
// the FS models.
//
// The leaf is an identityref. The switch writes its value without a prefix
// ("SPEED_25GB"); RFC 7950 section 9.10.3 reads an unprefixed value in
// the default namespace in effect on the element, which is
// openconfig-if-ethernet's, where the SPEED_* identities are defined. The
// builders write it the same way.
//
// The provider reads only ethernet/config/port-speed, never the state
// container: the switch refuses any read that names
// state/negotiated-duplex-mode, and state/port-speed lags behind on ports
// that are down.

// The two OpenConfig namespaces the provider uses, as the switch serves them
// (openconfig-interfaces, openconfig-if-ethernet@2020-07-10).
const (
	NSOCInterfaces = "http://openconfig.net/yang/interfaces"
	NSOCEthernet   = "http://openconfig.net/yang/interfaces/ethernet"
)

// PortSpeed is one OpenConfig interface's ethernet/config/port-speed.
type PortSpeed struct {
	Name string
	// Speed is the identity as the switch wrote it, with XML whitespace
	// trimmed, e.g. "SPEED_25GB"; nil if the leaf was absent. A prefixed
	// value ("oc-eth:SPEED_25GB") is kept as written: PortSpeedName does
	// not recognise it, so the provider reports it rather than guess what
	// the prefix means.
	Speed *string
}

// portSpeeds are the speeds the provider writes on an SFP28 group, spelled
// as on the CLI (`port speed-mode {25G | 10G | 1000}` in FS's CLI
// reference), with their OpenConfig identities.
var portSpeeds = [...]struct{ name, identity string }{
	{"1000", "SPEED_1GB"},
	{"10G", "SPEED_10GB"},
	{"25G", "SPEED_25GB"},
}

// DefaultPortSpeed is an SFP28 group's speed when nothing is configured: the
// 25G rate mode, which writes no line in the running configuration.
// Destroying a speed resource returns the group to it.
const DefaultPortSpeed = "25G"

// hundredGigSpeeds are the speeds the provider writes on a 100G port, spelled
// as the CLI shows them (` speed 40G`, ` speed 100G`), with their OpenConfig
// identities: the two the switch accepts on a 100G port.
var hundredGigSpeeds = [...]struct{ name, identity string }{
	{"40G", "SPEED_40GB"},
	{"100G", "SPEED_100GB"},
}

// DefaultHundredGigSpeed is what a 100G port with no `speed` line reads.
const DefaultHundredGigSpeed = "100G"

// HundredGigSpeedNames returns the speeds the provider writes on a 100G
// port: 40G, 100G.
func HundredGigSpeedNames() []string {
	out := make([]string, len(hundredGigSpeeds))
	for i, s := range hundredGigSpeeds {
		out[i] = s.name
	}
	return out
}

// HundredGigSpeedIdentities returns their identities: SPEED_40GB,
// SPEED_100GB.
func HundredGigSpeedIdentities() []string {
	out := make([]string, len(hundredGigSpeeds))
	for i, s := range hundredGigSpeeds {
		out[i] = s.identity
	}
	return out
}

// HundredGigSpeedName maps an identity read from a 100G port to the CLI's
// spelling: "SPEED_40GB" -> "40G". It returns false for any other value.
func HundredGigSpeedName(identity string) (string, bool) {
	for _, s := range hundredGigSpeeds {
		if s.identity == identity {
			return s.name, true
		}
	}
	return "", false
}

// EditInterfaceSpeed builds the edit that sets one 100G port's speed:
//
//	<interfaces xmlns="http://openconfig.net/yang/interfaces" xmlns:nc="…"><interface><name>Hu0/49</name><ethernet xmlns="http://openconfig.net/yang/interfaces/ethernet"><config><port-speed nc:operation="merge">SPEED_40GB</port-speed></config></ethernet></interface></interfaces>
//
// The same shape as EditPortSpeed, for one port and the 100G ports' speeds.
// It does not check that name is a 100G port: the caller and the policy do.
func EditInterfaceSpeed(name, speed string) (string, error) {
	for _, s := range hundredGigSpeeds {
		if s.name == speed {
			return editPortSpeeds([]string{name}, s.identity, "EditInterfaceSpeed")
		}
	}
	return "", fmt.Errorf("fsmodel: interface speed %q cannot be written: only %s are supported", speed, strings.Join(quoted(HundredGigSpeedNames()), ", "))
}

// EditPortSpeedRemove builds the edit that removes a port's port-speed, so
// the switch shows its default again (no `speed` line):
//
//	…<interface><name>Hu0/49</name><ethernet xmlns="…/ethernet"><config><port-speed nc:operation="remove"/></config></ethernet></interface></interfaces>
//
// It names no speed. "remove" rather than "delete": it succeeds when the
// leaf is already absent (RFC 6241 section 7.2). The caller verifies the
// read-back.
func EditPortSpeedRemove(name string) (string, error) {
	if err := checkEditName("EditPortSpeedRemove", name); err != nil {
		return "", err
	}
	return `<interfaces xmlns="` + NSOCInterfaces + `"` + ncDecl + `><interface><name>` + escapeText(name) +
		`</name><ethernet xmlns="` + NSOCEthernet + `"><config><port-speed nc:operation="` + OpRemove + `"/></config></ethernet></interface></interfaces>`, nil
}

// PortSpeedNames returns the speeds the provider writes, in the CLI's
// spelling: "1000", "10G", "25G".
func PortSpeedNames() []string {
	out := make([]string, len(portSpeeds))
	for i, s := range portSpeeds {
		out[i] = s.name
	}
	return out
}

// PortSpeedIdentities returns the identities the provider writes:
// SPEED_1GB, SPEED_10GB, SPEED_25GB.
func PortSpeedIdentities() []string {
	out := make([]string, len(portSpeeds))
	for i, s := range portSpeeds {
		out[i] = s.identity
	}
	return out
}

// PortSpeedIdentity maps a speed in the CLI's spelling to its identity:
// "10G" -> "SPEED_10GB". The match is exact; anything else is an error.
func PortSpeedIdentity(name string) (string, error) {
	for _, s := range portSpeeds {
		if s.name == name {
			return s.identity, nil
		}
	}
	return "", fmt.Errorf("fsmodel: port speed %q cannot be written: only %s are supported", name, strings.Join(quoted(PortSpeedNames()), ", "))
}

// PortSpeedName maps an identity read from the switch to the CLI's
// spelling: "SPEED_10GB" -> "10G". It returns false for any other value,
// including a speed the provider does not write (SPEED_100GB) and a
// prefixed value.
func PortSpeedName(identity string) (string, bool) {
	for _, s := range portSpeeds {
		if s.identity == identity {
			return s.name, true
		}
	}
	return "", false
}

// FilterPortSpeed selects the name and ethernet/config/port-speed of each
// named port, and nothing else:
//
//	<interfaces xmlns="http://openconfig.net/yang/interfaces"><interface><name>TF0/5</name><ethernet xmlns="http://openconfig.net/yang/interfaces/ethernet"><config><port-speed/></config></ethernet></interface></interfaces>
//
// The switch answers single-leaf reads of this shape. Names are used as
// content-match nodes in the order given, duplicates dropped, as in the FS
// filter builders (filter.go); with no names the filter selects every
// interface.
func FilterPortSpeed(names ...string) string {
	var sb strings.Builder
	sb.WriteString(`<interfaces xmlns="` + NSOCInterfaces + `">`)
	names = dedupe(names)
	if len(names) == 0 {
		sb.WriteString("<interface><name/>" + selectPortSpeed + "</interface>")
	}
	for _, n := range names {
		sb.WriteString("<interface><name>")
		sb.WriteString(escapeText(n))
		sb.WriteString("</name>" + selectPortSpeed + "</interface>")
	}
	sb.WriteString("</interfaces>")
	return sb.String()
}

const selectPortSpeed = `<ethernet xmlns="` + NSOCEthernet + `"><config><port-speed/></config></ethernet>`

// EditPortSpeed sets the speed (CLI spelling: "1000", "10G" or "25G") of
// every named port, in one edit, in the order given:
//
//	<interfaces xmlns="http://openconfig.net/yang/interfaces" xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0"><interface><name>TF0/5</name><ethernet xmlns="http://openconfig.net/yang/interfaces/ethernet"><config><port-speed nc:operation="merge">SPEED_10GB</port-speed></config></ethernet></interface>…</interfaces>
//
// The interface, ethernet and config elements carry no operation: a port
// is never created or deleted, and nothing but this one leaf is written.
// Only "merge" is produced; a destroy writes the default, SPEED_25GB.
//
// It returns an error for an unknown speed, no names, an empty name, a name
// given twice, or a name XML cannot carry. It does NOT check that the names
// form whole groups of four, nor the policy: the caller does, and the
// netconf package checks the final XML (sandbox.CheckEditConfig).
func EditPortSpeed(names []string, speed string) (string, error) {
	identity, err := PortSpeedIdentity(speed)
	if err != nil {
		return "", err
	}
	return editPortSpeeds(names, identity, "EditPortSpeed")
}

// editPortSpeeds builds a port-speed edit writing identity on names.
func editPortSpeeds(names []string, identity, caller string) (string, error) {
	if len(names) == 0 {
		return "", fmt.Errorf("fsmodel: %s: no ports", caller)
	}
	var sb strings.Builder
	sb.WriteString(`<interfaces xmlns="` + NSOCInterfaces + `"` + ncDecl + `>`)
	for i, n := range names {
		if err := checkEditName(caller, n); err != nil {
			return "", err
		}
		if slices.Contains(names[:i], n) {
			return "", fmt.Errorf("fsmodel: %s: %q is listed more than once", caller, n)
		}
		sb.WriteString("<interface><name>")
		sb.WriteString(escapeText(n))
		sb.WriteString(`</name><ethernet xmlns="` + NSOCEthernet + `"><config><port-speed nc:operation="` + OpMerge + `">`)
		sb.WriteString(identity)
		sb.WriteString("</port-speed></config></ethernet></interface>")
	}
	sb.WriteString("</interfaces>")
	return sb.String(), nil
}

// PortSpeed returns the OpenConfig entry with exactly this name. Like
// Interface, the pointer refers to the entry inside d.PortSpeeds.
func (d *Data) PortSpeed(name string) (*PortSpeed, bool) {
	if d == nil {
		return nil, false
	}
	for i := range d.PortSpeeds {
		if d.PortSpeeds[i].Name == name {
			return &d.PortSpeeds[i], true
		}
	}
	return nil, false
}

// ocInterface parses one OpenConfig /interfaces/interface entry, keeping
// only its name and ethernet/config/port-speed. Every other child (config,
// state, subinterfaces, ethernet/state, …) is skipped, as for the FS
// interfaces.
func (p *dataParser) ocInterface(n *node, idx int) error {
	name, err := keyText(n, NSOCInterfaces, "name", fmt.Sprintf("oc-if:interfaces/interface[#%d]", idx))
	if err != nil {
		return err
	}
	path := "oc-if:interfaces/interface[" + name + "]"
	if p.ocSeen[name] {
		return pathErr(path, "the interface appears more than once")
	}
	p.ocSeen[name] = true

	ps := PortSpeed{Name: name}
	seen := make(map[string]bool)
	for _, eth := range n.elements() {
		if !eth.is(NSOCEthernet, "ethernet") {
			continue
		}
		if err := once(eth, path, seen); err != nil {
			return err
		}
		ethPath := path + "/ethernet"
		ethSeen := make(map[string]bool)
		for _, cfg := range eth.elements() {
			if !cfg.is(NSOCEthernet, "config") {
				continue // state is never used (see the top of this file)
			}
			if err := once(cfg, ethPath, ethSeen); err != nil {
				return err
			}
			cfgPath := ethPath + "/config"
			leafSeen := make(map[string]bool)
			for _, l := range cfg.elements() {
				if !l.is(NSOCEthernet, "port-speed") {
					continue
				}
				v, err := stringLeaf(l, cfgPath, leafSeen)
				if err != nil {
					return err
				}
				t := strings.Trim(*v, xmlSpace)
				ps.Speed = &t
			}
		}
	}
	p.d.PortSpeeds = append(p.d.PortSpeeds, ps)
	return nil
}

// quoted returns each string in double quotes, for messages.
func quoted(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = fmt.Sprintf("%q", s)
	}
	return out
}
