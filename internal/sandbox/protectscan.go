package sandbox

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// The PROTECTION SCAN: the independent second line of defence in
// CheckEditConfig. It looks at every element of an edit, wherever it is and
// whatever its namespace, for the objects the operator protected. It reads
// the XML tokens itself instead of sharing the allowlist's parser, so a
// mistake in, or a loosening of, the allowlist cannot weaken it.
//
// Because it ignores namespaces and position, it also fires on documents the
// allowlist would refuse anyway (an OSPF augment naming a protected SVI,
// say). That is the point: such an edit is reported as ErrProtected, the
// strongest refusal.
//
// A protected VLAN is its entry (create, rename, delete), not its
// membership: ports may still be put into it or carry it. So only VLAN entry
// keys are scanned for VLANs, never a pvid or an allowed list.

// interfaceRefLeaves are element local names whose value names an
// interface, in addition to the key <interface><name>: bridge YANG
// MAC-table entries (interface-name), and OpenConfig's aggregate-id, a
// member's group (openconfig-if-aggregate; the switch reads it back as
// "AggregatePort 1"). An OpenConfig interface reference, a LEAF named
// "interface" (interface-ref/config/interface, or a LACP member's), and FS
// aggregateports' member leaf-list (a LEAF named "member") are handled in
// protectionCheckElement, because list entries have the same names.
var interfaceRefLeaves = []string{"interface-name", "aggregate-id"}

// interfaceKeyParents are the local names of the list entries whose <name>
// key is an interface name: FS and OpenConfig interfaces (and OpenConfig
// LACP's), FS aggregateports' groups (aggregateport) and member ports
// (member). A VLAN's <name> sits under <entry> and is not one.
var interfaceKeyParents = []string{"interface", "aggregateport", "member"}

// scanFrame is one open element during the scan.
type scanFrame struct {
	local  string // local name (namespace ignored on purpose)
	parent string // the parent's local name, "" at the top level
	// children counts the child elements, so a leaf (none) can be told
	// apart from a container or list entry with the same name.
	children int
	// segments are the character-data tokens directly inside the element.
	segments []string
	// all is the text of the element and all its descendants, in document
	// order (the XPath "string value").
	all strings.Builder
}

// candidates returns every reading of the element's value that a server
// might plausibly use: the direct text joined up, the full string value
// including descendants, and, if the text was split by a comment or CDATA
// section, each piece on its own. The first entry is the joined direct text.
func (f *scanFrame) candidates() []string {
	c := []string{strings.Join(f.segments, ""), f.all.String()}
	if len(f.segments) > 1 {
		c = append(c, f.segments...)
	}
	return c
}

// protectionScan returns an error wrapping ErrProtected if doc names a
// protected object anywhere (see CheckEditConfig for the exact rules), and
// one wrapping ErrNotAllowed if it names <statistics> (writing it clears an
// interface's counters). If it finds neither but something it cannot judge
// (malformed XML, a directive, a processing instruction, nesting deeper than
// maxDepth), it returns an error wrapping ErrNotAllowed. A protected object
// anywhere in the readable part of the document wins over such a problem.
func (p *Policy) protectionScan(doc []byte) error {
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = true

	var (
		stack   []*scanFrame
		problem error // first other problem; reported only if nothing is protected
	)
	notePlain := func(err error) {
		if problem == nil {
			problem = err
		}
	}
	path := func(extra string) string {
		var sb strings.Builder
		for _, f := range stack {
			sb.WriteString("/" + f.local)
		}
		if extra != "" {
			sb.WriteString("/" + extra)
		}
		return sb.String()
	}

	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			notePlain(fmt.Errorf("%w: malformed XML: %v", ErrNotAllowed, err))
			break // the decoder cannot continue after a syntax error
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "statistics" {
				return fmt.Errorf("%s: %w: writing an interface's statistics clears its counters", path("statistics"), ErrNotAllowed)
			}
			if len(stack) >= maxDepth {
				notePlain(fmt.Errorf("%s: %w: elements nested more than %d deep", path(t.Name.Local), ErrNotAllowed, maxDepth))
				return problem // stop: unbounded nesting is never legitimate
			}
			f := &scanFrame{local: t.Name.Local}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				f.parent = parent.local
				parent.children++
			}
			stack = append(stack, f)
		case xml.CharData:
			if len(stack) > 0 {
				top := stack[len(stack)-1]
				s := string(t) // copy: the decoder reuses t's bytes
				top.segments = append(top.segments, s)
				top.all.WriteString(s)
			}
		case xml.EndElement:
			f := stack[len(stack)-1]
			where := path("")
			stack = stack[:len(stack)-1]
			if len(stack) > 0 {
				stack[len(stack)-1].all.WriteString(f.all.String())
			}
			if err := p.protectionCheckElement(f, where); err != nil {
				return err
			}
		case xml.Directive:
			notePlain(fmt.Errorf("%w: directive <!%s>", ErrNotAllowed, abbreviate(string(t))))
		case xml.ProcInst:
			notePlain(fmt.Errorf("%w: processing instruction <?%s …?>", ErrNotAllowed, t.Target))
		}
	}
	return problem
}

// protectionCheckElement applies the protections to one closed element and
// returns an error wrapping ErrProtected, or nil.
func (p *Policy) protectionCheckElement(f *scanFrame, where string) error {
	cands := f.candidates()
	switch {
	case f.local == "id" && f.parent == "entry":
		// A VLAN entry's key.
		for _, c := range cands {
			if id, ok := looseUint(c); ok && p.protectedVLANs.Contains(id) {
				return fmt.Errorf("%s: value %q is VLAN %d: %w", where, c, id, ErrProtected)
			}
		}
	case f.local == "ap-number":
		// FS aggregateports: a member's group, by number. The group is the
		// interface Ag<N>, so a member joining a protected group is refused
		// too.
		for _, c := range cands {
			if n, ok := looseUint(c); ok {
				if d, ok := p.protectedMatch("Ag" + strconv.Itoa(n)); ok {
					return fmt.Errorf("%s: value %q is the aggregate port %q: %w", where, c, d, ErrProtected)
				}
			}
		}
	case f.local == "name" && slices.Contains(interfaceKeyParents, f.parent),
		slices.Contains(interfaceRefLeaves, f.local),
		f.local == "interface" && f.children == 0,
		f.local == "member" && f.children == 0:
		// An interface key, or a leaf that refers to an interface. (A
		// VLAN's <name> sits under <entry> and is not an interface name,
		// so it is not scanned. An <interface> or <member> with child
		// elements is a list entry, whose key is checked on its own.)
		for _, c := range cands {
			if d, ok := p.protectedMatch(c); ok {
				if d == c {
					return fmt.Errorf("%s: interface %q: %w", where, c, ErrProtected)
				}
				return fmt.Errorf("%s: interface %q: %w (it is a spelling of %q)", where, c, ErrProtected, d)
			}
		}
	}
	return nil
}

// looseUint reads s as generously as any server might read an unsigned
// integer, so that the scan catches every spelling of a protected VLAN or
// aggregate port number: whitespace and invisible formatting characters
// anywhere are ignored, and a leading "+" and leading zeros are accepted
// ("+0100" is 100). It reports false for anything else, or for a number too
// large to be a VLAN; such a value is refused by the allowlist, which accepts
// only canonical decimals.
func looseUint(s string) (int, bool) {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimPrefix(s, "+")
	s = strings.TrimLeft(s, "0")
	if s == "" {
		// Zero ("0", "000") or no digits at all: neither is a VLAN ID.
		return 0, false
	}
	if len(s) > 9 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}
