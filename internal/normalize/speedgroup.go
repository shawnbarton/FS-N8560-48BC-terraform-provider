package normalize

import (
	"strconv"
	"strings"
)

// SpeedGroupSize is the number of SFP28 ports that share one speed setting.
const SpeedGroupSize = 4

// SpeedGroup returns, in order, the four ports that share a speed setting
// with name, and true; or nil and false if name is not an SFP28 port
// (TF0/1 … TF0/48, as IsShortInterfaceName spells them).
//
// On the N8560-48BC the SFP28 ports are set in groups of four: 1-4, 5-8, …,
// 45-48. Both CLI commands, `port speed-mode` and `speed`, change all four
// ports of a group, and OpenConfig's port-speed reads the group's speed on
// every member. So TF0/6 gives TF0/5, TF0/6, TF0/7, TF0/8, and TF0/45 gives
// TF0/45 … TF0/48.
//
// The 100G ports (Hu0/49 … Hu0/56) are not covered: each has a speed of its
// own (IsHundredGigPort).
func SpeedGroup(name string) ([]string, bool) {
	rest, ok := strings.CutPrefix(name, "TF0/")
	if !ok || !IsShortInterfaceName(name) {
		return nil, false
	}
	n, err := parseDecimal(rest)
	if err != nil { // IsShortInterfaceName has checked it; defensive
		return nil, false
	}
	// Integer division rounds down: ports 45-48 give (44..47)/4 = 11, so
	// the group starts at 11*4+1 = 45.
	first := (n-1)/SpeedGroupSize*SpeedGroupSize + 1
	out := make([]string, SpeedGroupSize)
	for i := range out {
		out[i] = "TF0/" + strconv.Itoa(first+i)
	}
	return out, true
}

// IsHundredGigPort reports whether name is one of the 100G ports, Hu0/49 …
// Hu0/56, as IsShortInterfaceName spells them. Each has a speed of its own,
// the CLI's per-port `speed`, which OpenConfig's port-speed writes.
func IsHundredGigPort(name string) bool {
	rest, ok := strings.CutPrefix(name, "Hu0/")
	if !ok || !IsShortInterfaceName(name) {
		return false
	}
	n, err := parseDecimal(rest)
	return err == nil && n >= 49 && n <= 56
}
