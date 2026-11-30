package sandbox

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// The parser shared by the two allowlists (CheckEditConfig and
// CheckReadFilter). The protection scan (protectscan.go) deliberately does
// NOT use it: it reads the tokens itself, so a mistake here cannot weaken it.

// Limits on what the XML checks will look at. The provider's documents are a
// few hundred bytes and at most five elements deep
// (interfaces/interface/swport/allow-vlan/add-vlan); anything near these
// limits is a bug, not a request.
const (
	maxDocumentBytes = 256 * 1024
	maxDepth         = 16
)

// xnode is one element of a parsed document.
type xnode struct {
	// name is the element's resolved name: Space is the namespace URI the
	// prefix (or default namespace) was bound to, never the prefix itself.
	// An undeclared prefix is left in Space as written, so it can never
	// equal one of the namespace URIs this package accepts.
	name xml.Name
	// attrs are the element's attributes, without namespace declarations
	// (xmlns="…" and xmlns:p="…"), with resolved names like name.
	attrs []xml.Attr
	// children are the child elements in document order.
	children []*xnode
	// text holds the character data directly inside the element, one entry
	// per token. encoding/xml returns separate tokens for text on either
	// side of a comment or a CDATA section, so len(text) > 1 means the
	// value was split.
	text []string
	// comments counts the comments directly inside the element.
	comments int
}

// is reports whether n is the element local in namespace space.
func (n *xnode) is(space, local string) bool {
	return n.name.Space == space && n.name.Local == local
}

// parseDocument parses doc, a sequence of zero or more top-level elements
// (the inner XML of <config> or <filter>), into a tree, and returns the
// top-level elements. Every error wraps ErrNotAllowed.
//
// Refused: malformed XML (including what checkAttributes and checkRawToken
// refuse, which encoding/xml lets through), a directive (<!DOCTYPE …>,
// <!ENTITY …>), a processing instruction (including an XML declaration
// <?xml …?>), and non-whitespace text outside every element. Comments are
// kept out of the tree (only counted). It does not check what elements are
// allowed; the allowlists do that.
func parseDocument(doc []byte) ([]*xnode, error) {
	if len(doc) > maxDocumentBytes {
		return nil, fmt.Errorf("%w: the document is %d bytes, more than the %d-byte limit", ErrNotAllowed, len(doc), maxDocumentBytes)
	}
	d := xml.NewDecoder(bytes.NewReader(doc))
	d.Strict = true // the default; stated because the checks rely on it

	var roots, stack []*xnode
	for {
		// InputOffset is how many bytes the decoder has consumed, so
		// doc[before:after] is the token exactly as written.
		before := d.InputOffset()
		// Token, unlike RawToken, resolves namespace prefixes and checks
		// that start and end tags match.
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: malformed XML: %v", ErrNotAllowed, err)
		}
		if err := checkRawToken(tok, doc[before:d.InputOffset()]); err != nil {
			return nil, err
		}
		// A type switch picks the branch by the dynamic type of tok.
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxDepth {
				return nil, fmt.Errorf("%w: elements nested more than %d deep", ErrNotAllowed, maxDepth)
			}
			n := &xnode{name: t.Name}
			if err := checkAttributes(t); err != nil {
				return nil, err
			}
			for _, a := range t.Attr {
				if isNamespaceDecl(a) {
					continue
				}
				n.attrs = append(n.attrs, a)
			}
			if len(stack) == 0 {
				roots = append(roots, n)
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			}
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1] // Token guarantees it matches the top
		case xml.CharData:
			if len(stack) == 0 {
				if !isXMLSpace(string(t)) {
					return nil, fmt.Errorf("%w: text %q outside any element", ErrNotAllowed, abbreviate(string(t)))
				}
				continue
			}
			// string(t) copies: the decoder reuses t's bytes for the next token.
			top := stack[len(stack)-1]
			top.text = append(top.text, string(t))
		case xml.Comment:
			if len(stack) > 0 {
				stack[len(stack)-1].comments++
			}
		case xml.ProcInst:
			return nil, fmt.Errorf("%w: processing instruction <?%s …?>", ErrNotAllowed, t.Target)
		case xml.Directive:
			return nil, fmt.Errorf("%w: directive <!%s>", ErrNotAllowed, abbreviate(string(t)))
		default:
			return nil, fmt.Errorf("%w: unexpected XML token %T", ErrNotAllowed, tok)
		}
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("%w: the document contains no element", ErrNotAllowed)
	}
	return roots, nil
}

// isNamespaceDecl reports whether a is a namespace declaration: xmlns="…"
// (default namespace) or xmlns:p="…" (prefix p). encoding/xml leaves these
// names unresolved.
func isNamespaceDecl(a xml.Attr) bool {
	return a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns")
}

// The two namespaces that "Namespaces in XML 1.0" reserves (section 3).
const (
	xmlNamespaceURI   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNamespaceURI = "http://www.w3.org/2000/xmlns/"
)

// checkAttributes refuses attribute lists that encoding/xml accepts but the
// XML specifications forbid. Such a document is malformed, and parsers
// disagree about what it means, so the switch could read it differently
// from the checks here:
//
//   - the same attribute twice (XML 1.0 "Unique Att Spec"; for namespaces,
//     two prefixes bound to the same URI count as the same name). For a
//     namespace declaration Go keeps the LAST copy; a parser that keeps the
//     first would put the element in another namespace.
//   - declaring the reserved prefixes xml or xmlns, or binding any prefix
//     (or the default namespace) to the reserved namespaces, or binding a
//     prefix to "" ("Namespaces in XML 1.0", section 3). If xmlns were rebound to
//     the NETCONF namespace, a parser that honoured it would read
//     xmlns:operation="delete" as a NETCONF operation; Go reads it as a
//     declaration and the allowlist would never see it.
//   - binding any prefix (or the default namespace) to the namespace name
//     "xmlns". encoding/xml resolves an attribute x:foo, with x bound to
//     "xmlns", to {Space: "xmlns", Local: "foo"}: the same name as the
//     declaration xmlns:foo. isNamespaceDecl would then skip it, and the
//     allowlists, which refuse every attribute they do not know, would
//     never see it. Without such a binding, that name can only come from a
//     real declaration.
//   - a declaration of a prefix named "operation" (xmlns:operation="…").
//     To the XML Infoset a namespace declaration is an attribute, so this
//     is an "operation" attribute outside the NETCONF namespace, which
//     CheckEditConfig's contract refuses: a server that ignores prefixes
//     would act on it.
//
// The names in t.Attr are already resolved, so a lookup by xml.Name finds
// both kinds of duplicate. A map keeps this linear in the number of
// attributes, however many there are.
func checkAttributes(t xml.StartElement) error {
	seen := make(map[xml.Name]bool, len(t.Attr))
	for _, a := range t.Attr {
		if seen[a.Name] {
			return fmt.Errorf("%w: %s carries more than one attribute %s; XML forbids that, and parsers disagree about which copy counts",
				ErrNotAllowed, describeName(t.Name), attrName(a))
		}
		seen[a.Name] = true
		if !isNamespaceDecl(a) {
			continue
		}
		prefix := ""
		if a.Name.Space == "xmlns" {
			prefix = a.Name.Local
		}
		switch {
		case prefix == "xml" || prefix == "xmlns":
			return fmt.Errorf("%w: %s on %s declares the reserved prefix %q (Namespaces in XML 1.0 §3)",
				ErrNotAllowed, attrName(a), describeName(t.Name), prefix)
		case a.Value == xmlNamespaceURI || a.Value == xmlnsNamespaceURI:
			return fmt.Errorf("%w: %s on %s binds the reserved namespace %q (Namespaces in XML 1.0 §3)",
				ErrNotAllowed, attrName(a), describeName(t.Name), a.Value)
		case a.Value == "xmlns":
			return fmt.Errorf("%w: %s on %s binds the namespace name \"xmlns\"; an attribute in that namespace would look like a namespace declaration here and be skipped",
				ErrNotAllowed, attrName(a), describeName(t.Name))
		case prefix != "" && a.Value == "":
			return fmt.Errorf("%w: %s on %s binds a prefix to the empty namespace name (Namespaces in XML 1.0 §5)",
				ErrNotAllowed, attrName(a), describeName(t.Name))
		case prefix == "operation":
			return fmt.Errorf("%w: %s on %s is an \"operation\" attribute outside the NETCONF namespace %q; a server that ignores prefixes could act on it",
				ErrNotAllowed, attrName(a), describeName(t.Name), nsNetconf)
		}
	}
	return nil
}

// checkRawToken refuses what encoding/xml accepts in a token's raw bytes
// although XML 1.0 forbids it, so the token's meaning could differ between
// parsers:
//
//   - in a start tag, an attribute value followed directly by the next
//     attribute, with no whitespace (a="1"b="2"; production [40]);
//   - in a start tag or text, a character reference to a surrogate
//     (&#xD800; to &#xDFFF;; "Legal Character"). Go replaces it with
//     U+FFFD instead of failing.
//
// A CDATA section is literal text, so "&#xD800;" inside one is not a
// reference and is left alone. Comments are not checked (they are
// ignored, and Go already refuses "--" inside them).
func checkRawToken(tok xml.Token, raw []byte) error {
	switch tok.(type) {
	case xml.StartElement:
		if !attributesSeparated(raw) {
			return fmt.Errorf("%w: malformed XML: attributes not separated by whitespace in %q", ErrNotAllowed, abbreviate(string(raw)))
		}
	case xml.CharData:
		if bytes.HasPrefix(raw, []byte("<![CDATA[")) {
			return nil
		}
	default:
		return nil
	}
	if ref, ok := surrogateRef(raw); ok {
		return fmt.Errorf("%w: malformed XML: the character reference %q names a surrogate, which is not an XML character", ErrNotAllowed, ref)
	}
	return nil
}

// attributesSeparated reports whether, in the raw start tag tag, every
// attribute value is followed by XML whitespace, "/" or ">". A quote can
// only occur in a start tag as an attribute value's delimiter or inside
// a value quoted with the other kind, so tracking the open quote is enough.
func attributesSeparated(tag []byte) bool {
	var quote byte // the quote that opened the current value; 0 outside one
	for i, c := range tag {
		switch {
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote != 0 && c == quote:
			quote = 0
			if i+1 < len(tag) && !strings.ContainsRune(xmlSpace+"/>", rune(tag[i+1])) {
				return false
			}
		}
	}
	return true
}

// surrogateRef returns the first character reference in raw that names a
// surrogate, such as "&#xD800;" or "&#55296;". The decoder has already
// accepted raw, so every "&#" in it starts a complete reference; like the
// decoder, only a lower-case "x" introduces a hexadecimal one.
func surrogateRef(raw []byte) (string, bool) {
	for {
		i := bytes.Index(raw, []byte("&#"))
		if i < 0 {
			return "", false
		}
		raw = raw[i:]
		end := bytes.IndexByte(raw, ';')
		if end < 0 {
			return "", false
		}
		ref, digits, base := raw[:end+1], raw[2:end], 10
		if len(digits) > 0 && digits[0] == 'x' {
			digits, base = digits[1:], 16
		}
		if n, err := strconv.ParseUint(string(digits), base, 32); err == nil && n >= 0xD800 && n <= 0xDFFF {
			return string(ref), true
		}
		raw = raw[end+1:]
	}
}

// attrName spells an attribute's name for an error message: xmlns:p and
// xmlns as written, other names with their namespace.
func attrName(a xml.Attr) string {
	switch a.Name.Space {
	case "xmlns":
		return "xmlns:" + a.Name.Local
	case "":
		return a.Name.Local
	default:
		return fmt.Sprintf("%s (namespace %q)", a.Name.Local, a.Name.Space)
	}
}

// xmlSpace is the whitespace XML itself defines (space, tab, CR, LF).
// Unicode spaces such as U+00A0 are NOT whitespace to XML, and are not
// trimmed from values.
const xmlSpace = " \t\r\n"

// isXMLSpace reports whether s is empty or only XML whitespace.
func isXMLSpace(s string) bool {
	return strings.Trim(s, xmlSpace) == ""
}

// trimXMLSpace removes XML whitespace from both ends of s.
func trimXMLSpace(s string) string {
	return strings.Trim(s, xmlSpace)
}

// describe names an element for an error message, with its namespace.
func describe(n *xnode) string {
	return describeName(n.name)
}

func describeName(name xml.Name) string {
	if name.Space == "" {
		return fmt.Sprintf("<%s> (no namespace)", name.Local)
	}
	return fmt.Sprintf("<%s> in namespace %q", name.Local, name.Space)
}

// abbreviate shortens s for an error message.
func abbreviate(s string) string {
	const maxRunes = 40
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

// childPath appends n to an error-message path such as
// "/interfaces/interface".
func childPath(where string, n *xnode) string {
	return where + "/" + n.name.Local
}

// notAllowed builds an ErrNotAllowed error located at where.
func notAllowed(where, format string, args ...any) error {
	return fmt.Errorf("%s: %w: %s", where, ErrNotAllowed, fmt.Sprintf(format, args...))
}

// containerText refuses non-whitespace text directly inside a container
// element (whitespace between child elements is fine).
func containerText(n *xnode, where string) error {
	for _, t := range n.text {
		if !isXMLSpace(t) {
			return notAllowed(where, "text %q directly inside the container %s", abbreviate(t), describe(n))
		}
	}
	return nil
}

// leafText returns the value of a leaf element exactly as written (not
// trimmed). A leaf may not contain elements, and its value must be ONE piece
// of text: a comment or CDATA section inside a value ("TF0/1<!-- -->2")
// is refused, because a NETCONF server might read only the first piece
// ("TF0/1", a different port) while this package would see "TF0/12".
// Character references (&#52;) are fine: every XML parser expands them in
// place.
func leafText(n *xnode, where string) (string, error) {
	if len(n.children) > 0 {
		return "", notAllowed(where, "%s is a leaf and cannot contain the element %s", describe(n), describe(n.children[0]))
	}
	if n.comments > 0 || len(n.text) > 1 {
		return "", notAllowed(where, "the value of %s is split by a comment or a CDATA section; the switch might read only part of it", describe(n))
	}
	if len(n.text) == 0 {
		return "", nil
	}
	return n.text[0], nil
}

// noDuplicate refuses a second child with the same name as one already seen
// (for nodes that are not lists or leaf-lists). seen is updated.
func noDuplicate(seen map[xml.Name]bool, n *xnode, where string) error {
	if seen[n.name] {
		return notAllowed(where, "%s appears more than once", describe(n))
	}
	seen[n.name] = true
	return nil
}
