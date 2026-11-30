package normalize

import (
	"strconv"
	"strings"
)

// Interface names. NETCONF uses short names ("TF0/45"), the CLI long names
// ("TFGigabitEthernet 0/45"). The provider accepts ONLY the short names. The
// long-name parsing below exists solely to produce a helpful error hint; it
// never decides which port to write: an unproven mapping is a way
// to touch the wrong port.

// shortForm describes one family of NETCONF short names: a fixed prefix
// followed by a number in min..max.
type shortForm struct {
	prefix   string // exactly as NETCONF spells it, e.g. "TF0/"
	min, max int
}

// shortForms are the short-name families of this switch: the ports, the
// SVIs, management and null, and the aggregate ports Ag1 to Ag255 (FS and
// OpenConfig list a group as "Ag10"; the CLI takes `interface AggregatePort
// <1-255>`). No prefix is a prefix of another, so at most one entry can
// match a name.
var shortForms = []shortForm{
	{prefix: "TF0/", min: 1, max: 48},
	{prefix: "Hu0/", min: 49, max: 56},
	{prefix: "Vl", min: MinVLAN, max: MaxVLAN},
	{prefix: "Mg", min: 0, max: 9},
	{prefix: "Nu", min: 0, max: 9},
	{prefix: "Ag", min: MinAggregatePort, max: MaxAggregatePort},
}

// MinAggregatePort and MaxAggregatePort bound an aggregate port's number:
// the CLI's `interface AggregatePort <1-255>`.
const (
	MinAggregatePort = 1
	MaxAggregatePort = 255
)

// AggregatePortName returns the short name of aggregate port n: "Ag10". It
// does not check the range; IsAggregatePortName does.
func AggregatePortName(n int) string { return "Ag" + strconv.Itoa(n) }

// AggregatePortNumber returns n for an aggregate port's short name "Ag<n>",
// 1 <= n <= 255, written without leading zeros; false for anything else.
func AggregatePortNumber(name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, "Ag")
	if !ok {
		return 0, false
	}
	n, err := parseDecimal(rest)
	if err != nil || n < MinAggregatePort || n > MaxAggregatePort {
		return 0, false
	}
	return n, true
}

// IsAggregatePortName reports whether name is an aggregate port's short
// name, Ag1 to Ag255.
func IsAggregatePortName(name string) bool {
	_, ok := AggregatePortNumber(name)
	return ok
}

// IsPhysicalPortName reports whether name is a port that can be a member
// of an aggregate port: an SFP28 port TF0/1-TF0/48 or a 100G port
// Hu0/49-Hu0/56 (the CLI allows every port).
func IsPhysicalPortName(name string) bool {
	return IsShortInterfaceName(name) && (strings.HasPrefix(name, "TF0/") || strings.HasPrefix(name, "Hu0/"))
}

// IsShortInterfaceName reports whether name has the exact shape of a NETCONF
// short interface name of this switch:
//
//	TF0/<1-48>  Hu0/<49-56>  Vl<1-4094>  Mg<0-9>  Nu<0-9>  Ag<1-255>
//
// It checks shape only (prefix, slot "0/", decimal number without leading
// zeros, number in range), not whether the port exists. Case matters:
// "tf0/45" is not a short name. Surrounding whitespace is not allowed.
func IsShortInterfaceName(name string) bool {
	for _, f := range shortForms {
		// strings.CutPrefix returns the rest of name and whether the prefix
		// was there.
		if rest, ok := strings.CutPrefix(name, f.prefix); ok {
			n, err := parseDecimal(rest)
			return err == nil && n >= f.min && n <= f.max
		}
	}
	return false
}

// longForm describes how the CLI spells one interface type.
type longForm struct {
	keyword string // the full CLI keyword, lower case
	short   string // the NETCONF prefix it corresponds to, e.g. "TF"
}

// longForms are the CLI interface keywords ShortNameHint recognises. Any
// prefix of a keyword at least minAbbrevLen characters long is accepted as an
// abbreviation ("tf", "tfgig", "hu", "vl", "mgmt", …). The first two letters
// already differ between all keywords, so an abbreviation is never ambiguous.
// TenGigabitEthernet ("te") is deliberately absent: it is a different type.
var longForms = []longForm{
	{keyword: "tfgigabitethernet", short: "TF"},
	{keyword: "hundredgigabitethernet", short: "Hu"},
	{keyword: "vlan", short: "Vl"},
	{keyword: "mgmt", short: "Mg"},
	{keyword: "null", short: "Nu"},
	{keyword: "aggregateport", short: "Ag"},
}

// minAbbrevLen is the shortest accepted abbreviation of a CLI keyword.
const minAbbrevLen = 2

// ShortNameHint returns the short name to suggest when a user writes a CLI
// long name, for use in an error message, and false when it cannot suggest
// one. Matching is case-insensitive and tolerant of whitespace and of the
// common abbreviations, for example:
//
//	"TFGigabitEthernet 0/45", "tfgigabitethernet0/45", "TF 0/45" -> "TF0/45"
//	"HundredGigabitEthernet 0/49", "Hu 0/49"                     -> "Hu0/49"
//	"VLAN 100", "vlan100", "interface VLAN 100"                  -> "Vl100"
//	"Mgmt 0"                                                     -> "Mg0"
//	"Null 0"                                                     -> "Nu0"
//	"AggregatePort 10", "interface aggregateport 11"             -> "Ag10", "Ag11"
//
// It returns ("", false) for a name that is already a short name, and for
// anything it does not recognise.
//
// It only ever suggests a name that passes IsShortInterfaceName, and it does
// not rewrite the number: "TFGigabitEthernet 0/49" (no such TF port) and
// "TF0/041" (leading zero) get no hint. Whitespace is accepted around the
// name and between the type keyword and the number, not inside the number.
func ShortNameHint(name string) (string, bool) {
	if IsShortInterfaceName(name) {
		return "", false
	}

	// strings.Fields splits at any run of whitespace and drops leading and
	// trailing whitespace.
	fields := strings.Fields(name)
	if len(fields) > 0 && (strings.EqualFold(fields[0], "interface") || strings.EqualFold(fields[0], "int")) {
		fields = fields[1:]
	}

	var word, number string
	switch len(fields) {
	case 1: // "vlan100", "TF0/45": the keyword runs up to the first digit
		i := strings.IndexAny(fields[0], "0123456789")
		if i < 0 {
			return "", false
		}
		word, number = fields[0][:i], fields[0][i:]
	case 2: // "VLAN 100", "TFGigabitEthernet 0/45"
		word, number = fields[0], fields[1]
	default:
		return "", false
	}

	word = strings.ToLower(word)
	if len(word) < minAbbrevLen {
		return "", false
	}
	for _, f := range longForms {
		if strings.HasPrefix(f.keyword, word) {
			candidate := f.short + number
			if IsShortInterfaceName(candidate) {
				return candidate, true
			}
			return "", false
		}
	}
	return "", false
}

// LooseInterfaceKey folds a name for defence-in-depth comparisons against the
// protected interfaces: lower-case, with all whitespace dropped, and with a
// leading "interface" keyword dropped. "TFGigabitEthernet 0/5" ->
// "tfgigabitethernet0/5", " TF0/5 " -> "tf0/5". It is NOT a mapping between
// long and short names.
//
// The keyword is dropped after the whitespace, so "interfaceTF0/5" also
// folds to "tf0/5". Folding more makes the protections match more, which is
// the safe direction.
func LooseInterfaceKey(name string) string {
	folded := strings.Join(strings.Fields(strings.ToLower(name)), "")
	return strings.TrimPrefix(folded, "interface")
}
