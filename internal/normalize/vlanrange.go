// Package normalize holds pure functions that turn what the switch returns into
// a canonical form, so that equal things compare equal.
//
// Nothing here talks to the network.
//
// The main job is VLAN ranges. The switch stores a trunk's allowed VLANs as
// strings such as "1-4094" or "1-10,15-20", while a configuration may say
// "all", "1,2,3" or " 3 , 1-2". All of these are compared as sets.
package normalize

import (
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MinVLAN and MaxVLAN are the bounds of a VLAN ID on this switch
// (bridge YANG: `range "1..4094"`).
const (
	MinVLAN = 1
	MaxVLAN = 4094
)

// AllVLANsKeyword is the CLI keyword the switch reports back as "1-4094".
const AllVLANsKeyword = "all"

// vlanWords is the number of 64-bit words needed for one bit per ID
// 0..MaxVLAN (64 words = 4096 bits = 512 bytes).
const vlanWords = (MaxVLAN + 64) / 64

// VLANSet is an immutable set of VLAN IDs in MinVLAN..MaxVLAN.
//
// The zero value is the empty set and is ready to use. Methods never modify
// the receiver; operations return a new set.
type VLANSet struct {
	// words is a bitmap with one bit per VLAN ID: ID n is bit n%64 of
	// words[n/64]. Bits 0 and 4095 are never set. Because this is a
	// fixed-size array and not a slice, assigning or passing a VLANSet copies
	// the whole bitmap: two sets never share storage, so nothing can change a
	// set behind its owner's back.
	words [vlanWords]uint64
}

// allVLANs is the full set MinVLAN..MaxVLAN, built once at start-up.
var allVLANs = func() VLANSet {
	var s VLANSet
	s.addRange(MinVLAN, MaxVLAN)
	return s
}()

// ParseVLANRanges parses a range expression into a set.
//
// Accepted syntax:
//   - "all" (any case, surrounding whitespace ignored) is the full set 1-4094.
//   - otherwise a comma-separated list of tokens, each either "N" or "N-M"
//     with MinVLAN <= N <= M <= MaxVLAN. Whitespace around tokens and around
//     the dash is ignored. Order does not matter, and overlaps and duplicates
//     are merged.
//
// Errors (never silently "fixed", because a wrong guess here could put a port
// into the wrong VLAN):
//   - an empty string or a string of only whitespace
//   - an empty token ("1,,2", trailing comma)
//   - a non-numeric token, a sign ("+5", "-5"), or a number with a leading
//     zero ("010"): rejected to keep the syntax unambiguous
//   - a value outside MinVLAN..MaxVLAN (0, 4095)
//   - a reversed range ("10-5")
//   - "all" combined with anything else ("all,5")
//
// Error messages name the offending token and the full input.
func ParseVLANRanges(s string) (VLANSet, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return VLANSet{}, fmt.Errorf("invalid VLAN range expression %q: it is empty", s)
	}
	if strings.EqualFold(trimmed, AllVLANsKeyword) {
		return allVLANs, nil
	}

	var set VLANSet
	for i, raw := range strings.Split(s, ",") {
		tok := strings.TrimSpace(raw)
		lo, hi, err := parseVLANToken(tok)
		if err != nil {
			// %w wraps err, so errors.Is/As can still see it; the text
			// names the position, the token and the whole input.
			return VLANSet{}, fmt.Errorf("invalid VLAN range expression %q: element %d %q: %w", s, i+1, tok, err)
		}
		set.addRange(lo, hi)
	}
	return set, nil
}

// parseVLANToken parses one already-trimmed element of a range expression:
// "N" or "N-M". It returns the inclusive bounds (lo == hi for a single ID).
func parseVLANToken(tok string) (lo, hi int, err error) {
	switch {
	case tok == "":
		return 0, 0, errors.New("empty element (look for a doubled, leading or trailing comma)")
	case strings.EqualFold(tok, AllVLANsKeyword):
		return 0, 0, fmt.Errorf("%q must be the whole expression; it cannot be combined with other elements", AllVLANsKeyword)
	case strings.Count(tok, "-") > 1:
		return 0, 0, errors.New(`a range has exactly one "-" (negative numbers are not allowed)`)
	}

	// strings.Cut splits at the first "-"; found reports whether there was one.
	loStr, hiStr, found := strings.Cut(tok, "-")
	if !found {
		lo, err = parseVLANID(tok)
		return lo, lo, err
	}
	loStr, hiStr = strings.TrimSpace(loStr), strings.TrimSpace(hiStr)
	if loStr == "" {
		return 0, 0, errors.New(`missing number before "-" (negative numbers and signs are not allowed)`)
	}
	if hiStr == "" {
		return 0, 0, errors.New(`missing number after "-"`)
	}
	if lo, err = parseVLANID(loStr); err != nil {
		return 0, 0, fmt.Errorf("start of range %q: %w", loStr, err)
	}
	if hi, err = parseVLANID(hiStr); err != nil {
		return 0, 0, fmt.Errorf("end of range %q: %w", hiStr, err)
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("reversed range: start %d is greater than end %d", lo, hi)
	}
	return lo, hi, nil
}

// parseVLANID parses a single VLAN ID written as a plain decimal number and
// checks that it is in MinVLAN..MaxVLAN.
func parseVLANID(s string) (int, error) {
	n, err := parseDecimal(s)
	if err != nil {
		return 0, err
	}
	if n < MinVLAN || n > MaxVLAN {
		// Print s, not n: parseDecimal clamps huge numbers.
		return 0, fmt.Errorf("VLAN %s is outside %d-%d", s, MinVLAN, MaxVLAN)
	}
	return n, nil
}

// tooLarge stands in for any number with more than nine digits. It is above
// every bound this package checks against, so range checks reject it, and it
// spares us integer overflow on absurdly long inputs.
const tooLarge = 1_000_000_000

// parseDecimal parses s as a plain decimal number: ASCII digits only, no
// sign, and no leading zero (except "0" itself). Unlike strconv.Atoi, it
// rejects "+5", "-5" and "010", which keeps the accepted syntax unambiguous.
// IsShortInterfaceName uses it too, and only looks at whether it failed, so
// the VLAN-specific wording of the error text does not matter there.
func parseDecimal(s string) (int, error) {
	if s == "" {
		return 0, errors.New("missing number")
	}
	if s[0] == '+' || s[0] == '-' {
		return 0, errors.New("signs are not allowed")
	}
	// Indexing a string gives bytes; every non-ASCII character is made of
	// bytes >= 0x80, so it fails this test too.
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, notDecimalError(s)
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, errors.New("leading zeros are not allowed")
	}
	if len(s) > 9 {
		return tooLarge, nil
	}
	n, err := strconv.Atoi(s) // cannot fail: at most nine ASCII digits
	if err != nil {
		return 0, err
	}
	return n, nil
}

// notDecimalError explains why s is not a plain decimal number. Besides the
// bare fact, it names three mistakes that are easy to make when a value is
// pasted from a document, a web page or a chat window, so the message says
// how to fix them: a typographic dash that only looks like "-" (Word and
// Outlook swap them in automatically), an invisible formatting character
// (a byte order mark, a zero-width space, a soft hyphen), and IDs separated
// by spaces or semicolons instead of commas. The value is still rejected;
// nothing is "fixed".
func notDecimalError(s string) error {
	// strings.IndexFunc returns the byte offset of the first rune for which
	// the function is true, or -1.
	if i := strings.IndexFunc(s, isLookalikeDash); i >= 0 {
		r, _ := utf8.DecodeRuneInString(s[i:])
		return fmt.Errorf(`not a decimal number: %q (U+%04X) only looks like a hyphen; write a range with the plain ASCII "-", as in 100-109`, string(r), r)
	}
	// unicode.Cf is Unicode's "format" category: characters that are not
	// displayed, such as U+FEFF (byte order mark) and U+200B (zero-width
	// space).
	if i := strings.IndexFunc(s, func(r rune) bool { return unicode.Is(unicode.Cf, r) }); i >= 0 {
		r, _ := utf8.DecodeRuneInString(s[i:])
		return fmt.Errorf("not a decimal number: it contains the invisible character U+%04X, usually picked up by copy and paste; retype the value", r)
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r == ';' || unicode.IsSpace(r) }) {
		return errors.New("not a decimal number: separate VLAN IDs with commas, as in 100,101")
	}
	return errors.New("not a decimal number")
}

// isLookalikeDash reports whether r is a dash or minus sign other than the
// ASCII hyphen-minus "-" (U+002D), such as the en dash (U+2013), the em dash
// (U+2014) or the minus sign (U+2212). unicode.Pd is Unicode's "dash
// punctuation" category; it includes "-" itself, hence the first test.
func isLookalikeDash(r rune) bool {
	return r != '-' && (unicode.Is(unicode.Pd, r) || r == '\u2212')
}

// ParseVLANLeafList parses the entries of a YANG leaf-list such as
// swport/allow-vlan/add-vlan, where each entry is itself a range expression
// (each 1..256 characters long), and returns their union. An empty slice
// gives the empty set. Any invalid entry is an error.
//
// An entry longer than MaxLeafListEntryLength characters breaks the YANG
// length limit and is treated as invalid too.
func ParseVLANLeafList(entries []string) (VLANSet, error) {
	var set VLANSet
	for i, entry := range entries {
		// YANG lengths count characters, not bytes.
		if n := utf8.RuneCountInString(entry); n > MaxLeafListEntryLength {
			return VLANSet{}, fmt.Errorf("VLAN leaf-list entry %d (%q) is %d characters long; the YANG limit is %d",
				i+1, abbreviate(entry, 40), n, MaxLeafListEntryLength)
		}
		one, err := ParseVLANRanges(entry)
		if err != nil {
			return VLANSet{}, fmt.Errorf("VLAN leaf-list entry %d: %w", i+1, err)
		}
		set = set.Union(one)
	}
	return set, nil
}

// abbreviate shortens s to at most n characters plus "…", for error messages.
func abbreviate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

// NewVLANSet builds a set from individual IDs. IDs outside MinVLAN..MaxVLAN
// are an error.
func NewVLANSet(ids ...int) (VLANSet, error) {
	var set VLANSet
	for _, id := range ids {
		if id < MinVLAN || id > MaxVLAN {
			return VLANSet{}, fmt.Errorf("VLAN ID %d is outside %d-%d", id, MinVLAN, MaxVLAN)
		}
		set.addRange(id, id)
	}
	return set, nil
}

// MustVLANSet is NewVLANSet for constants in code and tests; it panics on
// error.
func MustVLANSet(ids ...int) VLANSet {
	set, err := NewVLANSet(ids...)
	if err != nil {
		panic("normalize.MustVLANSet: " + err.Error())
	}
	return set
}

// VLANRange returns the set lo..hi inclusive. It is an error if lo > hi or
// either bound is outside MinVLAN..MaxVLAN.
func VLANRange(lo, hi int) (VLANSet, error) {
	for _, id := range []int{lo, hi} {
		if id < MinVLAN || id > MaxVLAN {
			return VLANSet{}, fmt.Errorf("VLAN range %d-%d: VLAN ID %d is outside %d-%d", lo, hi, id, MinVLAN, MaxVLAN)
		}
	}
	if lo > hi {
		return VLANSet{}, fmt.Errorf("VLAN range %d-%d is reversed: start is greater than end", lo, hi)
	}
	var set VLANSet
	set.addRange(lo, hi)
	return set, nil
}

// addRange adds lo..hi (inclusive) to s. Callers must have checked that
// MinVLAN <= lo <= hi <= MaxVLAN. It is the only code that sets bits, and it
// has a pointer receiver because it changes s: use it only on a set that is
// still being built and has not been handed to anyone.
//
// It sets whole 64-bit words at a time, so a long expression such as many
// copies of "1-4094" stays cheap to parse.
func (s *VLANSet) addRange(lo, hi int) {
	for id := lo; id <= hi; {
		word, bit := id/64, id%64
		n := min(64-bit, hi-id+1) // how many bits to set in this word
		mask := ^uint64(0)        // all 64 bits
		if n < 64 {
			mask = (uint64(1)<<n - 1) << bit
		}
		s.words[word] |= mask
		id += n
	}
}

// String returns the canonical form: ascending, comma-separated, with every
// run of two or more consecutive IDs written as "lo-hi" and single IDs as
// "N". Examples: {1,2,3,5} -> "1-3,5"; {7,8} -> "7-8"; the full set ->
// "1-4094" (NOT "all": "all" is input syntax only); the empty set -> "".
func (s VLANSet) String() string {
	return strings.Join(s.tokens(), ",")
}

// tokens returns the elements of the canonical form ("1-3", "5", …) in
// ascending order; String joins them with commas.
func (s VLANSet) tokens() []string {
	var toks []string
	id := MinVLAN
	for id <= MaxVLAN {
		if !s.Contains(id) {
			id++
			continue
		}
		lo := id
		for id < MaxVLAN && s.Contains(id+1) {
			id++
		}
		if lo == id {
			toks = append(toks, strconv.Itoa(lo))
		} else {
			toks = append(toks, strconv.Itoa(lo)+"-"+strconv.Itoa(id))
		}
		id++
	}
	return toks
}

// Contains reports whether id is in the set.
func (s VLANSet) Contains(id int) bool {
	if id < MinVLAN || id > MaxVLAN {
		return false
	}
	return s.words[id/64]&(uint64(1)<<(id%64)) != 0
}

// IDs returns the IDs in ascending order. The caller may modify the slice.
func (s VLANSet) IDs() []int {
	ids := make([]int, 0, s.Len())
	for w, word := range s.words {
		for word != 0 {
			bit := bits.TrailingZeros64(word) // index of the lowest set bit
			ids = append(ids, w*64+bit)
			word &= word - 1 // clear the lowest set bit
		}
	}
	return ids
}

// Len returns the number of IDs in the set.
func (s VLANSet) Len() int {
	n := 0
	for _, word := range s.words {
		n += bits.OnesCount64(word)
	}
	return n
}

// IsEmpty reports whether the set has no IDs.
func (s VLANSet) IsEmpty() bool {
	return s.words == [vlanWords]uint64{}
}

// Equal reports whether both sets hold exactly the same IDs.
func (s VLANSet) Equal(o VLANSet) bool {
	// Go compares arrays element by element with ==.
	return s.words == o.words
}

// IsSubsetOf reports whether every ID of s is in o. The empty set is a
// subset of every set.
func (s VLANSet) IsSubsetOf(o VLANSet) bool {
	for i := range s.words {
		// &^ is "AND NOT": the bits of s that are not in o.
		if s.words[i]&^o.words[i] != 0 {
			return false
		}
	}
	return true
}

// The set operations below change s and return it. That is safe because s
// is a value receiver: the method works on its own copy of the caller's set.

// Union returns s ∪ o.
func (s VLANSet) Union(o VLANSet) VLANSet {
	for i := range s.words {
		s.words[i] |= o.words[i]
	}
	return s
}

// Intersect returns s ∩ o.
func (s VLANSet) Intersect(o VLANSet) VLANSet {
	for i := range s.words {
		s.words[i] &= o.words[i]
	}
	return s
}

// Subtract returns s \ o.
func (s VLANSet) Subtract(o VLANSet) VLANSet {
	for i := range s.words {
		s.words[i] &^= o.words[i]
	}
	return s
}

// CanonicalVLANRanges parses s and returns its canonical String form.
// "all" and "1-4094" both give "1-4094".
func CanonicalVLANRanges(s string) (string, error) {
	set, err := ParseVLANRanges(s)
	if err != nil {
		return "", err
	}
	return set.String(), nil
}

// EquivalentVLANRanges reports whether a and b describe the same set
// ("all" ≡ "1-4094", "1,2,3" ≡ "1-3", order and whitespace ignored).
// An error in either input is returned as an error, never as "not equal".
func EquivalentVLANRanges(a, b string) (bool, error) {
	setA, err := ParseVLANRanges(a)
	if err != nil {
		return false, err
	}
	setB, err := ParseVLANRanges(b)
	if err != nil {
		return false, err
	}
	return setA.Equal(setB), nil
}

// MaxLeafListEntryLength is the YANG length limit of one add-vlan / rmv-vlan
// entry (bridge YANG: `length "1..256"`).
const MaxLeafListEntryLength = 256

// SplitForLeafList formats the set canonically and splits it into entries of
// at most maxLen characters each, splitting only at commas, so that every
// entry is itself a valid range expression. maxLen < 1 means
// MaxLeafListEntryLength. The empty set gives nil.
//
// Entries are filled greedily in ascending order. It panics if maxLen is
// shorter than one element of the canonical form (which cannot be split at a
// comma), because no correct answer exists; the longest element, "4093-4094",
// has 9 characters, so this never happens for maxLen >= 9 or the default.
//
// Not used for writes: the switch reports a trunk's list as one entry, and
// the provider writes it the same way. How FSOS splits a list longer than
// one entry is unknown; this split is the provider's own choice.
func SplitForLeafList(s VLANSet, maxLen int) []string {
	if maxLen < 1 {
		maxLen = MaxLeafListEntryLength
	}
	toks := s.tokens()
	if len(toks) == 0 {
		return nil
	}

	var entries []string
	var cur strings.Builder
	for _, tok := range toks {
		if len(tok) > maxLen {
			panic(fmt.Sprintf("normalize.SplitForLeafList: maxLen %d is shorter than the element %q, which cannot be split at a comma", maxLen, tok))
		}
		// Start a new entry if ",tok" would not fit in the current one.
		if cur.Len() > 0 && cur.Len()+1+len(tok) > maxLen {
			entries = append(entries, cur.String())
			cur.Reset()
		}
		if cur.Len() > 0 {
			cur.WriteByte(',')
		}
		cur.WriteString(tok)
	}
	return append(entries, cur.String())
}
