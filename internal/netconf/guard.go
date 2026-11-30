package netconf

// The wire guard: the last check before bytes leave the provider.
//
// nemith.io/netconf writes every message (hello and RPCs) through a
// transport.Transport. guardedTransport (transport.go) buffers each outgoing
// message, hands the complete bytes to wireGuard.check, and only forwards them
// to the SSH channel if the check passes. So whatever this package's higher
// layers do, the switch can only ever receive:
//
//	<hello>          once, first, capabilities only
//	<get-config>     source running|candidate, WITH a subtree filter that
//	                 passes sandbox.CheckReadFilter
//	<get>            WITH a subtree filter selecting only netconf-state
//	<edit-config>    target candidate, error-option rollback-on-error or
//	                 stop-on-error, a <config> body that passes
//	                 sandbox.CheckEditConfig (no <url>)
//	<lock>/<unlock>  candidate (running only if lock_running is set)
//	<validate>       source candidate
//	<commit>         <confirmed/> plus a <confirm-timeout> with exactly the
//	                 configured value; or empty, but only as the confirming
//	                 commit: right after this session's confirmed commit,
//	                 with no edit-config or cancel-commit in between (a
//	                 plain commit would otherwise commit the candidate for
//	                 good, without the revert safety net);
//	                 never <persist> or <persist-id>
//	<cancel-commit>  empty (no <persist-id>)
//	<discard-changes>, <close-session>
//	<copy-config>    with save_to_startup only: source running, target
//	                 startup, as the very next RPC after this session's
//	                 confirming commit
//
// Everything else, including any other <copy-config>, <delete-config>,
// <kill-session>, <get-schema>, any other mention of <startup>, any element in
// another namespace (the Ruijie "cli" module), any message that is not
// well-formed XML, and any message containing "]]>]]>" (the NETCONF 1.0
// end-of-message delimiter, which would split the message on the wire), is
// refused and nothing is sent.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/sandbox"
)

// maxOutgoingMessage bounds what the guard will parse. The provider's
// messages are a few hundred bytes; anything near this is a bug.
const maxOutgoingMessage = 256 * 1024

// GuardError is returned (wrapped) when the wire guard refuses a message.
// Nothing was sent.
type GuardError struct {
	Reason string
}

func (e *GuardError) Error() string { return "wire guard refused to send: " + e.Reason }

// errGuard builds a *GuardError.
func errGuard(format string, args ...any) error {
	return &GuardError{Reason: fmt.Sprintf(format, args...)}
}

// persistTag finds a <persist> or <persist-id> start tag with any prefix.
// '<' cannot appear unescaped in text, so this cannot match user data such
// as a description that contains the word "persist".
var persistTag = regexp.MustCompile(`<([A-Za-z_][\w.\-]*:)?persist(-id)?[\s/>]`)

// startupTag finds a <startup> element with any prefix.
var startupTag = regexp.MustCompile(`<([A-Za-z_][\w.\-]*:)?startup[\s/>]`)

// endOfMessage is the NETCONF 1.0 end-of-message delimiter (RFC 6242,
// section 4.3). With that framing (used when the switch does not offer base:1.1)
// the switch ends a message at the first "]]>]]>" and reads what follows as
// a NEW message: one hidden inside a comment would never be seen by the
// checks below. The provider never sends it (">" in text is escaped as
// "&gt;"), so it is refused everywhere, whatever the framing.
var endOfMessage = []byte("]]>]]>")

// wireGuard holds what the guard needs to know. It is immutable after
// creation except for helloSeen and confirmPending, which are only touched
// while the transport's mutex is held.
type wireGuard struct {
	policy      *sandbox.Policy
	lockRunning bool
	// saveToStartup: save_to_startup is on, so the save of running to
	// startup may be sent.
	saveToStartup bool
	// confirmTimeouts are the confirm-timeout values (seconds) this client
	// may send: the configured one, plus the "wait" hook's if enabled.
	confirmTimeouts map[int64]bool
	helloSeen       bool
	// confirmPending is true after a confirmed commit was allowed, until
	// the confirming (plain) commit, an edit-config or a cancel-commit. A
	// plain <commit/> is only allowed while it is true.
	confirmPending bool
	// saveNext is true from the confirming commit to the next RPC: the
	// save is allowed only there, so it never copies a change that is
	// still waiting for its confirming commit (it would survive the
	// revert in startup).
	saveNext bool
}

// gnode is a parsed element of an outgoing message.
type gnode struct {
	name     xml.Name
	attrs    []xml.Attr // without namespace declarations
	children []*gnode
	text     strings.Builder
	// innerStart/innerEnd are byte offsets of the element's content (between
	// its start and end tags) in the original message.
	innerStart, innerEnd int64
}

func (n *gnode) trimmedText() string { return string(trimXMLSpace([]byte(n.text.String()))) }

// check returns nil if msg may be sent.
func (g *wireGuard) check(msg []byte) error {
	if len(msg) > maxOutgoingMessage {
		return errGuard("message of %d bytes exceeds the %d-byte limit", len(msg), maxOutgoingMessage)
	}
	// Belt and braces, on the raw bytes, before any parsing.
	if persistTag.Match(msg) {
		return errGuard("<persist>/<persist-id> must never be sent: the confirmed commit's revert must stay tied to this session")
	}
	namesStartup := startupTag.Match(msg)
	if namesStartup && !g.saveToStartup {
		return errGuard("nothing may name the <startup> datastore unless save_to_startup is on")
	}
	if bytes.Contains(msg, endOfMessage) {
		return errGuard("the message contains \"]]>]]>\", the NETCONF 1.0 end-of-message delimiter: with that framing the switch would split the message there and run the rest as another message")
	}

	root, err := parseGuardTree(msg)
	if err != nil {
		return errGuard("not well-formed XML: %v", err)
	}
	if root.name.Space != fsmodel.NSNetconf {
		return errGuard("top element %s is not in the NETCONF base namespace", fmtName(root.name))
	}

	switch root.name.Local {
	case "hello":
		return g.checkHello(root)
	case "rpc":
		if !g.helloSeen {
			return errGuard("an <rpc> before the <hello>")
		}
		return g.checkRPC(root, msg, namesStartup)
	default:
		return errGuard("unexpected top element %s", fmtName(root.name))
	}
}

func (g *wireGuard) checkHello(root *gnode) error {
	if g.helloSeen {
		return errGuard("a second <hello>")
	}
	if len(root.attrs) != 0 {
		return errGuard("attributes on <hello>")
	}
	if len(root.children) != 1 || !isNC(root.children[0], "capabilities") {
		return errGuard("<hello> must contain exactly <capabilities>")
	}
	for _, c := range root.children[0].children {
		if !isNC(c, "capability") || len(c.children) != 0 {
			return errGuard("<capabilities> may only contain <capability> elements")
		}
	}
	g.helloSeen = true
	return nil
}

func (g *wireGuard) checkRPC(root *gnode, msg []byte, namesStartup bool) error {
	saveNext := g.saveNext
	g.saveNext = false
	for _, a := range root.attrs {
		if a.Name.Space != "" || a.Name.Local != "message-id" {
			return errGuard("unexpected attribute %s on <rpc>", fmtName(a.Name))
		}
	}
	if len(root.children) != 1 {
		return errGuard("<rpc> must contain exactly one operation, found %d", len(root.children))
	}
	op := root.children[0]
	if op.name.Space != fsmodel.NSNetconf {
		return errGuard("operation %s is not a NETCONF base operation (CLI-over-NETCONF and vendor RPCs are never sent)", fmtName(op.name))
	}
	if len(op.attrs) != 0 {
		return errGuard("attributes on <%s>", op.name.Local)
	}
	if namesStartup && op.name.Local != "copy-config" {
		return errGuard("<%s> names the <startup> datastore; only the save after a confirmed write may (save_to_startup)", op.name.Local)
	}

	switch op.name.Local {
	case "get-config":
		return g.checkGetConfig(op, msg)
	case "get":
		return g.checkGet(op, msg)
	case "edit-config":
		if err := g.checkEditConfig(op, msg); err != nil {
			return err
		}
		// An edit after a confirmed commit would be made permanent by the
		// confirming commit without a confirm window of its own.
		g.confirmPending = false
		return nil
	case "lock", "unlock":
		return g.checkLock(op)
	case "validate":
		return g.checkSingleDatastore(op, "source", "candidate")
	case "commit":
		return g.checkCommit(op)
	case "copy-config":
		return g.checkCopyConfig(op, saveNext)
	case "cancel-commit", "discard-changes", "close-session":
		if len(op.children) != 0 || op.trimmedText() != "" {
			return errGuard("<%s> must be empty", op.name.Local)
		}
		if op.name.Local == "cancel-commit" {
			// After a cancel-commit the candidate may still hold the edit;
			// a plain commit now would make it permanent.
			g.confirmPending = false
		}
		return nil
	default:
		return errGuard("<%s> is not an operation the provider ever sends (never: copy-config, delete-config, kill-session, get-schema)", op.name.Local)
	}
}

func (g *wireGuard) checkGetConfig(op *gnode, msg []byte) error {
	var source, filter *gnode
	for _, c := range op.children {
		switch {
		case isNC(c, "source") && source == nil:
			source = c
		case isNC(c, "filter") && filter == nil:
			filter = c
		default:
			return errGuard("unexpected %s in <get-config>", fmtName(c.name))
		}
	}
	if source == nil {
		return errGuard("<get-config> without <source>")
	}
	if err := checkDatastoreChoice(source, "running", "candidate"); err != nil {
		return err
	}
	if filter == nil {
		return errGuard("<get-config> without a filter: unfiltered reads are never sent (a stuck unfiltered read can lock NETCONF out of the switch)")
	}
	body, err := g.subtreeFilterBody(filter, msg)
	if err != nil {
		return err
	}
	if err := g.policy.CheckReadFilter(body); err != nil {
		return errGuard("read filter refused: %v", err)
	}
	return nil
}

func (g *wireGuard) checkGet(op *gnode, msg []byte) error {
	if len(op.children) != 1 || !isNC(op.children[0], "filter") {
		return errGuard("<get> must contain exactly one <filter>: unfiltered reads are never sent")
	}
	body, err := g.subtreeFilterBody(op.children[0], msg)
	if err != nil {
		return err
	}
	// <get> is only used for netconf-state (state data). Every top element
	// of the filter must be netconf-state.
	tops, err := topLevelNames(body)
	if err != nil {
		return errGuard("filter: %v", err)
	}
	if len(tops) == 0 {
		return errGuard("<get> with an empty filter")
	}
	for _, n := range tops {
		if n.Space != fsmodel.NSMonitoring || n.Local != "netconf-state" {
			return errGuard("<get> is only used for netconf-state, not %s", fmtName(n))
		}
	}
	if err := g.policy.CheckReadFilter(body); err != nil {
		return errGuard("read filter refused: %v", err)
	}
	return nil
}

// trimXMLSpace removes XML whitespace (space, tab, CR, LF) from both ends.
// Not bytes.TrimSpace: that also removes Unicode spaces such as U+00A0,
// which would then be sent to the switch without the policy check having
// seen them.
func trimXMLSpace(b []byte) []byte { return bytes.Trim(b, " \t\r\n") }

// subtreeFilterBody checks <filter type="subtree"> and returns its inner XML.
func (g *wireGuard) subtreeFilterBody(filter *gnode, msg []byte) ([]byte, error) {
	if len(filter.attrs) != 1 || filter.attrs[0].Name.Space != "" || filter.attrs[0].Name.Local != "type" || filter.attrs[0].Value != "subtree" {
		return nil, errGuard(`a filter must be exactly <filter type="subtree"> (xpath is not advertised)`)
	}
	body := trimXMLSpace(msg[filter.innerStart:filter.innerEnd])
	if len(body) == 0 {
		return nil, errGuard("an empty filter selects everything; unfiltered reads are never sent")
	}
	if err := sameMeaningAlone(filter, body); err != nil {
		return nil, err
	}
	return body, nil
}

func (g *wireGuard) checkEditConfig(op *gnode, msg []byte) error {
	var target, config *gnode
	seen := map[string]bool{}
	for _, c := range op.children {
		if c.name.Space != fsmodel.NSNetconf || seen[c.name.Local] {
			return errGuard("unexpected or repeated %s in <edit-config>", fmtName(c.name))
		}
		seen[c.name.Local] = true
		switch c.name.Local {
		case "target":
			target = c
		case "config":
			config = c
		case "default-operation":
			if v := c.trimmedText(); v != "merge" && v != "none" {
				return errGuard("default-operation %q is never sent (replace is treated as merge by FSOS)", v)
			}
		case "error-option":
			if v := c.trimmedText(); v != "rollback-on-error" && v != "stop-on-error" {
				return errGuard("error-option %q is never sent", v)
			}
		case "test-option":
			if v := c.trimmedText(); v != "test-then-set" {
				return errGuard("test-option %q is never sent", v)
			}
		default:
			return errGuard("<%s> in <edit-config> is never sent (no <url> edits)", c.name.Local)
		}
	}
	if target == nil || config == nil {
		return errGuard("<edit-config> needs <target> and <config>")
	}
	if err := checkDatastoreChoice(target, "candidate"); err != nil {
		return errGuard("edits go to <candidate> only, never <running>: %v", err)
	}
	if len(config.attrs) != 0 {
		return errGuard("attributes on <config>")
	}
	body := trimXMLSpace(msg[config.innerStart:config.innerEnd])
	if err := sameMeaningAlone(config, body); err != nil {
		return err
	}
	if err := g.policy.CheckEditConfig(body); err != nil {
		return errGuard("edit refused by the policy: %v", err)
	}
	return nil
}

func (g *wireGuard) checkLock(op *gnode) error {
	allowed := []string{"candidate"}
	if g.lockRunning {
		allowed = append(allowed, "running")
	}
	return g.checkSingleDatastore(op, "target", allowed...)
}

func (g *wireGuard) checkSingleDatastore(op *gnode, child string, allowed ...string) error {
	if len(op.children) != 1 || !isNC(op.children[0], child) {
		return errGuard("<%s> must contain exactly <%s>", op.name.Local, child)
	}
	return checkDatastoreChoice(op.children[0], allowed...)
}

func (g *wireGuard) checkCommit(op *gnode) error {
	if len(op.children) == 0 {
		if op.trimmedText() != "" {
			return errGuard("text inside <commit>")
		}
		// A plain commit is permanent: allow it only as the confirming
		// commit of this session's pending confirmed commit, so that every
		// write goes through a confirmed commit.
		if !g.confirmPending {
			return errGuard("a plain <commit/> is only sent as the confirming commit, right after this session's confirmed commit; " +
				"anything else would commit the candidate for good, without the revert safety net")
		}
		g.confirmPending = false
		g.saveNext = g.saveToStartup
		return nil
	}
	var confirmed, timeout *gnode
	for _, c := range op.children {
		switch {
		case isNC(c, "confirmed") && confirmed == nil:
			confirmed = c
		case isNC(c, "confirm-timeout") && timeout == nil:
			timeout = c
		default:
			return errGuard("unexpected %s in <commit> (never <persist> or <persist-id>)", fmtName(c.name))
		}
	}
	if confirmed == nil || len(confirmed.children) != 0 || confirmed.trimmedText() != "" || len(confirmed.attrs) != 0 {
		return errGuard("a <commit> with children must be a confirmed commit with an empty <confirmed/>")
	}
	if timeout == nil {
		return errGuard("a confirmed commit must carry an explicit <confirm-timeout> (never rely on the 600 s default)")
	}
	secs, err := strconv.ParseInt(timeout.trimmedText(), 10, 64)
	if err != nil || !g.confirmTimeouts[secs] {
		return errGuard("confirm-timeout %q is not the configured value", timeout.trimmedText())
	}
	g.confirmPending = true
	return nil
}

// checkCopyConfig allows one <copy-config> only: save_to_startup's save,
// from running to startup, as the very next RPC after this session's
// confirming commit (saveNext). Never a <url>, a <config> source, or any
// other datastore.
func (g *wireGuard) checkCopyConfig(op *gnode, saveNext bool) error {
	if !g.saveToStartup {
		return errGuard("<copy-config> is never sent unless save_to_startup is on")
	}
	if !saveNext {
		return errGuard("<copy-config> is only sent as the save right after this session's confirming commit: " +
			"at any other time running may hold a change that is not confirmed, and startup would keep it after the revert")
	}
	var source, target *gnode
	for _, c := range op.children {
		switch {
		case isNC(c, "source") && source == nil:
			source = c
		case isNC(c, "target") && target == nil:
			target = c
		default:
			return errGuard("unexpected %s in <copy-config>", fmtName(c.name))
		}
	}
	if source == nil || target == nil || op.trimmedText() != "" {
		return errGuard("<copy-config> needs exactly <source> and <target>")
	}
	if err := checkDatastoreChoice(source, "running"); err != nil {
		return errGuard("the save copies running, nothing else: %v", err)
	}
	if err := checkDatastoreChoice(target, "startup"); err != nil {
		return errGuard("the save writes startup, nothing else: %v", err)
	}
	return nil
}

// checkDatastoreChoice checks that n (a <source> or <target>) contains
// exactly one empty element naming one of the allowed datastores.
func checkDatastoreChoice(n *gnode, allowed ...string) error {
	if len(n.attrs) != 0 || n.trimmedText() != "" || len(n.children) != 1 {
		return errGuard("<%s> must contain exactly one datastore", n.name.Local)
	}
	ds := n.children[0]
	if ds.name.Space != fsmodel.NSNetconf || len(ds.children) != 0 || ds.trimmedText() != "" || len(ds.attrs) != 0 {
		return errGuard("<%s> must name a datastore as an empty element", n.name.Local)
	}
	for _, a := range allowed {
		if ds.name.Local == a {
			return nil
		}
	}
	return errGuard("datastore <%s> is not allowed here (allowed: %s)", ds.name.Local, strings.Join(allowed, ", "))
}

func isNC(n *gnode, local string) bool {
	return n.name.Space == fsmodel.NSNetconf && n.name.Local == local
}

func fmtName(n xml.Name) string {
	if n.Space == "" {
		return "<" + n.Local + ">"
	}
	return "<" + n.Local + "> in namespace " + strconv.Quote(n.Space)
}

// parseGuardTree parses a complete message into a gnode tree, recording the
// byte offsets of each element's content. It refuses directives (DOCTYPE,
// ENTITY) and processing instructions, and anything but exactly one root
// element.
func parseGuardTree(msg []byte) (*gnode, error) {
	d := xml.NewDecoder(bytes.NewReader(msg))
	d.Strict = true
	var (
		stack []*gnode
		root  *gnode
	)
	for {
		before := d.InputOffset()
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &gnode{name: t.Name, innerStart: d.InputOffset()}
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					continue
				}
				n.attrs = append(n.attrs, a)
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, errors.New("more than one top element")
				}
				root = n
			} else {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, n)
			}
			stack = append(stack, n)
			if len(stack) > 64 {
				return nil, errors.New("nesting too deep")
			}
		case xml.EndElement:
			n := stack[len(stack)-1]
			n.innerEnd = before
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if len(trimXMLSpace(t)) != 0 {
					return nil, errors.New("text outside the top element")
				}
				continue
			}
			stack[len(stack)-1].text.Write(t)
		case xml.Comment:
			// ignored
		case xml.ProcInst:
			return nil, fmt.Errorf("processing instruction <?%s?> not allowed", t.Target)
		case xml.Directive:
			return nil, errors.New("directives (<!DOCTYPE>, <!ENTITY>) not allowed")
		}
	}
	if root == nil {
		return nil, errors.New("no element")
	}
	return root, nil
}

// sameMeaningAlone checks that body, the content of n, resolves to the same
// element and attribute names when parsed on its own as it does inside the
// message. The policy checks the body on its own, but the switch reads it
// inside the message: a prefix (or default namespace) declared outside the
// body would make the two differ. Example: with xmlns:nc declared on
// <config>, nc:operation="delete" is a delete for the switch, but an
// attribute in an undeclared namespace "nc" for a check of the body alone.
// The provider's bodies always declare their own namespaces.
func sameMeaningAlone(n *gnode, body []byte) error {
	var inMessage []string
	var walk func(*gnode)
	walk = func(x *gnode) {
		inMessage = append(inMessage, nameSignature(x.name, x.attrs))
		for _, c := range x.children {
			walk(c)
		}
	}
	for _, c := range n.children {
		walk(c)
	}

	var alone []string
	d := xml.NewDecoder(bytes.NewReader(body))
	d.Strict = true
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errGuard("the body of <%s> does not parse on its own: %v", n.name.Local, err)
		}
		if t, ok := tok.(xml.StartElement); ok {
			var attrs []xml.Attr
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					continue
				}
				attrs = append(attrs, a)
			}
			alone = append(alone, nameSignature(t.Name, attrs))
		}
	}
	if strings.Join(alone, "\n") != strings.Join(inMessage, "\n") {
		return errGuard("the body of <%s> uses a namespace declared outside it, so it would not mean the same to the policy check as to the switch; "+
			"a body must declare its own namespaces", n.name.Local)
	}
	return nil
}

// nameSignature renders an element's resolved name and its attributes'
// resolved names, for sameMeaningAlone.
func nameSignature(name xml.Name, attrs []xml.Attr) string {
	var b strings.Builder
	b.WriteString("{" + name.Space + "}" + name.Local)
	for _, a := range attrs {
		b.WriteString(" {" + a.Name.Space + "}" + a.Name.Local)
	}
	return b.String()
}

// topLevelNames returns the resolved names of the top elements of a
// fragment.
func topLevelNames(fragment []byte) ([]xml.Name, error) {
	d := xml.NewDecoder(bytes.NewReader(fragment))
	d.Strict = true
	var names []xml.Name
	depth := 0
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				names = append(names, t.Name)
			}
			depth++
		case xml.EndElement:
			depth--
		}
	}
}
