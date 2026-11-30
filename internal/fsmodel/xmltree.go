package fsmodel

// A small namespace-aware XML tree, shared by ParseData and Canonical.
//
// Why not just xml.Decoder.Token? Token resolves prefixes for us, but when a
// prefix is NOT declared it silently leaves the prefix itself in Name.Space
// (so <if:interfaces> with no xmlns:if becomes namespace "if"). That would
// make an undeclared prefix look like a real, if unknown, namespace. Here the
// decoder is used in "raw" mode (RawToken: no prefix resolution, no tag
// matching) and both jobs are done by hand, so that an undeclared prefix or a
// mismatched end tag is an error instead of a silent misreading.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const (
	// xmlNamespace is the namespace that the reserved prefix "xml" is always
	// bound to (as in xml:lang); xmlnsNamespace is the one for "xmlns".
	xmlNamespace   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNamespace = "http://www.w3.org/2000/xmlns/"

	// maxDepth bounds element nesting. Real NETCONF data is a few tens of
	// levels deep; the limit only stops pathological input from exhausting
	// memory in the recursive code that walks the tree.
	maxDepth = 256
)

// node is one element, or one run of text, in a parsed XML tree.
type node struct {
	// name is the element name with Space set to the namespace URI (never a
	// prefix). It is the zero value for a text node.
	name xml.Name
	// attrs are the element's attributes with namespace-qualified names.
	// Namespace declarations (xmlns, xmlns:p) are not attributes and are
	// not kept.
	attrs []xml.Attr
	// children holds elements and text in document order. Adjacent text is
	// merged into one text node, also across dropped comments and
	// processing instructions, so <a>x<!-- c -->y</a> has one child "xy".
	children []*node
	// text is the content of a text node, with entity references such as
	// &lt; already decoded.
	text   string
	isText bool
}

// is reports whether n is an element with this namespace URI and local name.
func (n *node) is(space, local string) bool {
	return !n.isText && n.name.Space == space && n.name.Local == local
}

// elements returns the element children of n (text children are skipped).
func (n *node) elements() []*node {
	var out []*node
	for _, c := range n.children {
		if !c.isText {
			out = append(out, c)
		}
	}
	return out
}

// hasElements reports whether n has at least one element child.
func (n *node) hasElements() bool {
	for _, c := range n.children {
		if !c.isText {
			return true
		}
	}
	return false
}

// textContent returns the concatenated text children of n.
func (n *node) textContent() string {
	var sb strings.Builder
	for _, c := range n.children {
		if c.isText {
			sb.WriteString(c.text)
		}
	}
	return sb.String()
}

// appendText adds text to n, merging it with a preceding text node.
func (n *node) appendText(s string) {
	if s == "" {
		return
	}
	if k := len(n.children); k > 0 && n.children[k-1].isText {
		n.children[k-1].text += s
		return
	}
	n.children = append(n.children, &node{text: s, isText: true})
}

// frame is one open element during parsing.
type frame struct {
	el  *node
	raw xml.Name          // the name as written (prefix, local), to match the end tag
	ns  map[string]string // prefixes declared on this element; "" is the default namespace
}

// parseFragment parses an XML document or fragment (zero or more top-level
// elements) into trees. It is strict:
//
//   - malformed XML, a mismatched or missing end tag, an undeclared
//     namespace prefix, a duplicate attribute, or non-whitespace text
//     outside any element is an error;
//   - a directive (<!DOCTYPE …>, <!ENTITY …>) is an error;
//   - one UTF-8 byte order mark at the very start is skipped; UTF-16 input
//     is an error that says how to save the file as UTF-8;
//   - comments, processing instructions and the XML declaration are dropped;
//   - whitespace between top-level elements is dropped. Inside elements all
//     text is kept as it is; what to do with it is up to the caller.
func parseFragment(b []byte) ([]*node, error) {
	// A UTF-8 byte order mark at the very start is an encoding signature,
	// not part of the document (XML 1.0, section 4.3.3); Windows tools write one.
	// encoding/xml would report it as text outside any element.
	b = bytes.TrimPrefix(b, utf8BOM)
	if bytes.HasPrefix(b, utf16LEBOM) || bytes.HasPrefix(b, utf16BEBOM) {
		return nil, errors.New("the input is UTF-16 (it starts with a UTF-16 byte order mark), but NETCONF XML is UTF-8: " +
			`save it as UTF-8 (Windows PowerShell 5.1 writes UTF-16 for "> file"; use "| Out-File -Encoding utf8" instead)`)
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	var (
		top   []*node
		stack []frame
	)
	// lookup finds the URI bound to prefix, innermost declaration first.
	lookup := func(prefix string) (string, bool) {
		for i := len(stack) - 1; i >= 0; i-- {
			if uri, ok := stack[i].ns[prefix]; ok {
				return uri, true
			}
		}
		switch prefix {
		case "":
			return "", true // no default namespace declared: "no namespace"
		case "xml":
			return xmlNamespace, true
		}
		return "", false
	}

	for {
		tok, err := d.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		// A type switch: t has the concrete token type in each case.
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxDepth {
				return nil, fmt.Errorf("elements nested deeper than %d", maxDepth)
			}
			ns, rest, err := namespaceDecls(t.Attr)
			if err != nil {
				return nil, fmt.Errorf("element <%s>: %w", rawName(t.Name), err)
			}
			// Push first, so this element's own declarations are in scope
			// for its name and attributes.
			stack = append(stack, frame{raw: t.Name, ns: ns})
			el := &node{}
			if el.name, err = resolveName(t.Name, true, lookup); err != nil {
				return nil, fmt.Errorf("element <%s>: %w", rawName(t.Name), err)
			}
			seen := make(map[xml.Name]bool, len(rest))
			for _, a := range rest {
				name, err := resolveName(a.Name, false, lookup)
				if err != nil {
					return nil, fmt.Errorf("element <%s>, attribute %s: %w", rawName(t.Name), rawName(a.Name), err)
				}
				if seen[name] {
					return nil, fmt.Errorf("element <%s>: attribute %s appears more than once", rawName(t.Name), rawName(a.Name))
				}
				seen[name] = true
				el.attrs = append(el.attrs, xml.Attr{Name: name, Value: a.Value})
			}
			stack[len(stack)-1].el = el
			if len(stack) == 1 {
				top = append(top, el)
			} else {
				parent := stack[len(stack)-2].el
				parent.children = append(parent.children, el)
			}

		case xml.EndElement:
			if len(stack) == 0 {
				return nil, fmt.Errorf("unexpected end tag </%s>", rawName(t.Name))
			}
			if open := stack[len(stack)-1].raw; t.Name != open {
				return nil, fmt.Errorf("end tag </%s> does not match <%s>", rawName(t.Name), rawName(open))
			}
			stack = stack[:len(stack)-1]

		case xml.CharData:
			// string(t) copies: the decoder reuses t's bytes for the next token.
			s := string(t)
			if len(stack) == 0 {
				if !isXMLSpace(s) {
					return nil, fmt.Errorf("text outside any element: %q", s)
				}
				continue
			}
			stack[len(stack)-1].el.appendText(s)

		case xml.Directive:
			return nil, errors.New("XML directives (<!DOCTYPE …>, <!ENTITY …>) are not allowed")

		case xml.Comment, xml.ProcInst:
			// Dropped. The XML declaration <?xml …?> is a ProcInst; the
			// decoder has already rejected a non-UTF-8 encoding in it.
		}
	}
	if len(stack) != 0 {
		return nil, fmt.Errorf("unexpected end of input: <%s> is not closed", rawName(stack[len(stack)-1].raw))
	}
	return top, nil
}

// namespaceDecls splits raw attributes into namespace declarations (returned
// as a prefix -> URI map, nil if there are none) and ordinary attributes.
func namespaceDecls(attrs []xml.Attr) (map[string]string, []xml.Attr, error) {
	var (
		ns   map[string]string
		rest []xml.Attr
	)
	declare := func(prefix, uri string) error {
		if _, dup := ns[prefix]; dup {
			return fmt.Errorf("namespace prefix %q declared twice", prefix)
		}
		if ns == nil {
			ns = make(map[string]string)
		}
		ns[prefix] = uri
		return nil
	}
	for _, a := range attrs {
		switch {
		case a.Name.Space == "" && a.Name.Local == "xmlns":
			if a.Value == xmlNamespace || a.Value == xmlnsNamespace {
				return nil, nil, fmt.Errorf("reserved namespace %q cannot be the default namespace", a.Value)
			}
			if err := declare("", a.Value); err != nil {
				return nil, nil, err
			}
		case a.Name.Space == "xmlns":
			prefix := a.Name.Local
			switch {
			case prefix == "xmlns":
				return nil, nil, errors.New(`the prefix "xmlns" cannot be declared`)
			case prefix == "xml" && a.Value != xmlNamespace,
				prefix != "xml" && (a.Value == xmlNamespace || a.Value == xmlnsNamespace):
				return nil, nil, fmt.Errorf("prefix %q cannot be bound to %q", prefix, a.Value)
			case a.Value == "":
				return nil, nil, fmt.Errorf("prefix %q is bound to an empty namespace (not allowed in XML 1.0)", prefix)
			case !isNCName(prefix):
				return nil, nil, fmt.Errorf("invalid namespace prefix %q", prefix)
			}
			if err := declare(prefix, a.Value); err != nil {
				return nil, nil, err
			}
		default:
			rest = append(rest, a)
		}
	}
	return ns, rest, nil
}

// resolveName replaces the prefix in raw.Space with its namespace URI.
// Unprefixed elements take the default namespace; unprefixed attributes have
// no namespace (XML Namespaces, section 6.2).
func resolveName(raw xml.Name, isElement bool, lookup func(string) (string, bool)) (xml.Name, error) {
	if !isNCName(raw.Local) {
		return xml.Name{}, fmt.Errorf("invalid name %q", rawName(raw))
	}
	if raw.Space == "" && !isElement {
		return xml.Name{Local: raw.Local}, nil
	}
	if raw.Space == "xmlns" {
		return xml.Name{}, fmt.Errorf("the prefix \"xmlns\" cannot be used on %q", rawName(raw))
	}
	uri, ok := lookup(raw.Space)
	if !ok {
		return xml.Name{}, fmt.Errorf("undeclared namespace prefix %q", raw.Space)
	}
	return xml.Name{Space: uri, Local: raw.Local}, nil
}

// isNCName is a light check that s can be a local name or prefix: not empty
// and no colon (the decoder has already checked the other characters).
func isNCName(s string) bool {
	return s != "" && !strings.Contains(s, ":")
}

// rawName formats a name as written, for error messages.
func rawName(n xml.Name) string {
	if n.Space == "" {
		return n.Local
	}
	return n.Space + ":" + n.Local
}

// isXMLSpace reports whether s consists only of XML whitespace (space, tab,
// CR, LF). Note: strings.TrimSpace would also strip Unicode spaces such as
// U+00A0, which XML does not treat as whitespace.
func isXMLSpace(s string) bool {
	return strings.Trim(s, xmlSpace) == ""
}

// xmlSpace lists the XML whitespace characters, for strings.Trim.
const xmlSpace = " \t\r\n"

// Byte order marks: U+FEFF encoded as UTF-8, UTF-16 little-endian and
// UTF-16 big-endian. They are variables because Go has no constant byte
// slices.
var (
	utf8BOM    = []byte{0xEF, 0xBB, 0xBF}
	utf16LEBOM = []byte{0xFF, 0xFE}
	utf16BEBOM = []byte{0xFE, 0xFF}
)

// isXMLChar reports whether r may appear in an XML 1.0 document
// (production [2] Char).
func isXMLChar(r rune) bool {
	return r == 0x9 || r == 0xA || r == 0xD ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

// validXMLText reports whether s is valid UTF-8 made only of characters XML
// can carry. NUL and most other control characters cannot be sent in XML at
// all, not even escaped.
func validXMLText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !isXMLChar(r) {
			return false
		}
	}
	return true
}

// invalidXMLChar describes the first character of s that XML cannot carry,
// for an error message a user can act on, e.g. "U+001B (character 3)" or
// "the invalid UTF-8 byte 0xFF (character 3)". Characters are counted from 1.
// It returns "" if s is valid.
func invalidXMLChar(s string) string {
	pos := 0
	// Ranging over a string decodes UTF-8: i is the byte offset of rune r.
	// An invalid byte comes back as utf8.RuneError (U+FFFD) with size 1,
	// which is how it is told apart from a real, valid U+FFFD.
	for i, r := range s {
		pos++
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(s[i:]); size == 1 {
				return fmt.Sprintf("the invalid UTF-8 byte 0x%02X (character %d)", s[i], pos)
			}
		}
		if !isXMLChar(r) {
			return fmt.Sprintf("%U (character %d)", r, pos)
		}
	}
	return ""
}

// textEscaper escapes text for the XML the builders produce. A
// strings.Replacer is safe for concurrent use, so one shared value is fine.
// CR is written as a character reference because an XML parser turns a raw
// CR (or CRLF) into LF.
var textEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	`"`, "&quot;",
	"'", "&apos;",
	"\r", "&#xD;",
)

// escapeText returns s escaped as XML character data. Characters that XML
// cannot carry (and invalid UTF-8) are replaced with U+FFFD, as
// encoding/xml does; builders that can return an error reject such input
// with validXMLText first instead.
func escapeText(s string) string {
	if !validXMLText(s) {
		// strings.Map turns each invalid UTF-8 byte into U+FFFD by itself;
		// the function replaces valid runes that XML does not allow.
		s = strings.Map(func(r rune) rune {
			if isXMLChar(r) {
				return r
			}
			return utf8.RuneError
		}, s)
	}
	return textEscaper.Replace(s)
}
