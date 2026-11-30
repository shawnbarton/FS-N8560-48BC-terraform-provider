package fsmodel

import (
	"cmp"
	"encoding/xml"
	"fmt"
	"slices"
	"strings"
)

// XML canonicalisation, for comparing XML by meaning rather than by bytes.
// The netconf package uses it to compare the candidate with running before a
// write, and a read-back with the state before a change.

// Canonical returns a canonical text form of an XML document or fragment.
// Two inputs with the same Canonical form mean the same thing to a NETCONF
// server. The rules:
//
//   - Element and attribute names are qualified by namespace URI; which prefix
//     was used, and where the namespace was declared, do not matter.
//   - Namespace declarations (xmlns, xmlns:p) are not attributes; they are
//     dropped. Other attributes are sorted by (namespace URI, local name).
//   - Text that is only whitespace is dropped. Other text is kept exactly
//     (not trimmed), because whitespace inside a leaf such as description is
//     significant.
//     Precisely: whitespace-only text is dropped when it sits between child
//     elements (indentation). In an element with NO child elements the text
//     is the element's value and is kept even if it is only whitespace, so
//     <description> </description> and <description/> stay different (a
//     description of one space is not an empty description).
//   - <a></a> and <a/> are the same.
//   - Comments, processing instructions and the XML declaration are dropped.
//   - A directive (<!DOCTYPE …>, <!ENTITY …>) is an error.
//   - Several top-level elements are allowed (a fragment); their order is
//     kept.
//   - Sibling order is kept.
//
// Malformed XML is an error, and so are an undeclared namespace prefix (its
// meaning is unknown) and non-whitespace text outside any element. Empty or
// whitespace-only input gives "".
//
// The output format is an implementation detail, but must be deterministic
// and must not be ambiguous (escape text and attribute values).
//
// The format used: one line, XML-like, with every name written in Clark
// notation {namespace-uri}local-name (or just local-name when it has no
// namespace), e.g.
//
//	<{urn:fs:params:xml:ns:yang:interfaces}interfaces><{urn:fs:params:xml:ns:yang:interfaces}interface>…
//
// Text, attribute values and URIs are escaped (&amp; &lt; &gt; &quot;, tab,
// LF and CR as character references, and { } in URIs), so text can never be
// mistaken for markup and the output never contains a raw line break.
func Canonical(b []byte) (string, error) {
	return canonical(b, false)
}

// CanonicalUnordered is Canonical with sibling elements (at every level, and
// top-level elements too) sorted by their own canonical form, so that list
// order does not matter (the switch returns interfaces unsorted).
// Use it to compare data, not filters.
func CanonicalUnordered(b []byte) (string, error) {
	return canonical(b, true)
}

// Equivalent reports whether Canonical(a) == Canonical(b).
func Equivalent(a, b []byte) (bool, error) {
	return equivalent(a, b, Canonical)
}

// EquivalentUnordered reports whether CanonicalUnordered(a) == CanonicalUnordered(b).
func EquivalentUnordered(a, b []byte) (bool, error) {
	return equivalent(a, b, CanonicalUnordered)
}

// equivalent compares a and b with the given canonicalisation function (in Go
// a function is a value and can be passed like any other).
func equivalent(a, b []byte, canon func([]byte) (string, error)) (bool, error) {
	ca, err := canon(a)
	if err != nil {
		return false, fmt.Errorf("first document: %w", err)
	}
	cb, err := canon(b)
	if err != nil {
		return false, fmt.Errorf("second document: %w", err)
	}
	return ca == cb, nil
}

func canonical(b []byte, unordered bool) (string, error) {
	top, err := parseFragment(b)
	if err != nil {
		return "", fmt.Errorf("fsmodel: canonical XML: %w", err)
	}
	return renderNodes(top, unordered), nil
}

// renderNodes renders a list of siblings, sorted if unordered is set.
func renderNodes(nodes []*node, unordered bool) string {
	parts := make([]string, len(nodes))
	for i, n := range nodes {
		if n.isText {
			parts[i] = canonEscaper.Replace(n.text)
		} else {
			parts[i] = renderElement(n, unordered)
		}
	}
	if unordered {
		slices.Sort(parts)
	}
	return strings.Join(parts, "")
}

// renderElement renders one element and everything inside it.
func renderElement(n *node, unordered bool) string {
	var sb strings.Builder
	name := canonName(n.name.Space, n.name.Local)
	sb.WriteString("<")
	sb.WriteString(name)

	// slices.Clone + SortFunc: sort a copy, leaving the tree untouched.
	attrs := slices.Clone(n.attrs)
	slices.SortFunc(attrs, func(a, b xml.Attr) int {
		return cmp.Or(cmp.Compare(a.Name.Space, b.Name.Space), cmp.Compare(a.Name.Local, b.Name.Local))
	})
	for _, a := range attrs {
		sb.WriteString(" ")
		sb.WriteString(canonName(a.Name.Space, a.Name.Local))
		sb.WriteString(`="`)
		sb.WriteString(canonEscaper.Replace(a.Value))
		sb.WriteString(`"`)
	}

	content := renderNodes(canonicalContent(n), unordered)
	if content == "" {
		sb.WriteString("/>")
		return sb.String()
	}
	sb.WriteString(">")
	sb.WriteString(content)
	sb.WriteString("</")
	sb.WriteString(name)
	sb.WriteString(">")
	return sb.String()
}

// canonicalContent applies the whitespace rule: in an element that has child
// elements, whitespace-only text is indentation and is dropped; in an element
// without child elements, the text is a value and is kept as it is.
func canonicalContent(n *node) []*node {
	if !n.hasElements() {
		return n.children
	}
	out := make([]*node, 0, len(n.children))
	for _, c := range n.children {
		if c.isText && isXMLSpace(c.text) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// canonName writes a name in Clark notation: {uri}local, or local alone when
// there is no namespace. A local name cannot start with "{", so the two
// forms cannot be confused.
func canonName(space, local string) string {
	if space == "" {
		return local
	}
	return "{" + canonEscaper.Replace(space) + "}" + local
}

// canonEscaper escapes text, attribute values and namespace URIs in the
// canonical form.
var canonEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"\t", "&#9;",
	"\n", "&#10;",
	"\r", "&#13;",
	"{", "&#123;",
	"}", "&#125;",
)
