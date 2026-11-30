package netconf

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	ncnetconf "nemith.io/netconf"
	"nemith.io/netconf/rpc"
	ncssh "nemith.io/netconf/transport/ssh"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/sshdial"
)

// Capability URIs the provider looks for (RFC 6241, section 8).
const (
	capPrefix          = "urn:ietf:params:netconf:"
	capCandidate       = "urn:ietf:params:netconf:capability:candidate:1.0"
	capConfirmed10     = "urn:ietf:params:netconf:capability:confirmed-commit:1.0"
	capConfirmed11     = "urn:ietf:params:netconf:capability:confirmed-commit:1.1"
	capRollbackOnError = "urn:ietf:params:netconf:capability:rollback-on-error:1.0"
	capValidate10      = "urn:ietf:params:netconf:capability:validate:1.0"
	capValidate11      = "urn:ietf:params:netconf:capability:validate:1.1"
	capWritableRunning = "urn:ietf:params:netconf:capability:writable-running:1.0"
	capStartup         = "urn:ietf:params:netconf:capability:startup:1.0"
	stuckSessionAdvice = "Before running Terraform again, check on the switch CLI which NETCONF sessions exist (`show netconf session`) and wait until this session is gone. Do not retry in a loop: with `netconf max-sessions 1` an abandoned session locks NETCONF out."
	sessionLimitAdvice = "This is what the session limit looks like: `netconf max-sessions` (1 after a reload) is used up, possibly by a session abandoned after a timeout. Check the sessions on the switch CLI (start with `show netconf ?`), wait, and do not retry in a loop."
)

// closeSession is the <close-session> operation (nemith has no exported
// type for it; its Session.Close always sends one, which we do not want on
// the timeout path).
type closeSession struct {
	XMLName xml.Name `xml:"urn:ietf:params:xml:ns:netconf:base:1.0 close-session"`
}

// session is one open NETCONF session. It is used by one goroutine at a
// time (the client's mutex is held for its whole life).
type session struct {
	c      *Client
	ssh    *ssh.Client
	nc     *ncnetconf.Session
	info   SessionInfo
	stopKA func()

	broken bool // the connection was dropped; nothing more may be sent
	closed bool

	// logID is the session id for the send/recv log lines. Those run on
	// nemith's goroutines, so they must not read s.info (written by ours).
	logID atomic.Uint64

	rpcs, reads int
}

// openSession dials, exchanges hellos, reads netconf-state and applies the
// other-sessions policy. With strictOthers false, other sessions only
// produce a warning (used for the read-back after a 1.0 revert, where the
// switch may not have removed our previous session yet).
func (c *Client) openSession(ctx context.Context, strictOthers bool) (*session, error) {
	if err := ctx.Err(); err != nil {
		return nil, &Error{Kind: KindCanceled, Op: "connect", Msg: "the operation was cancelled before connecting.", Err: err}
	}
	start := time.Now()
	cl, err := c.dialer.Dial(ctx)
	if err != nil {
		kind := KindConnect
		if errors.Is(err, sshdial.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) {
			kind = KindTimeout
		}
		return nil, &Error{Kind: kind, Op: "ssh connect", Msg: "could not open the SSH connection to the switch.", Err: err}
	}
	// Let the switch finish ending the previous session before asking for
	// a new one. The SSH login is not a NETCONF session: the switch admits
	// one, against netconf max-sessions, at the subsystem request, so the
	// login overlaps the wait.
	gap, err := c.waitSessionGap(ctx)
	if err != nil {
		_ = cl.Close()
		return nil, &Error{Kind: KindCanceled, Op: "connect", Msg: "the operation was cancelled while waiting for the previous session to end; the SSH connection was closed.", Err: err}
	}

	// Opening the SSH channel and requesting the "netconf" subsystem take no
	// context in x/crypto/ssh, and wait for the switch's answer for ever.
	// Bound them with the RPC timeout and the caller's context: closing the
	// connection unblocks them.
	octx, ocancel := context.WithTimeout(ctx, c.settings.RPCTimeout)
	stopOpen := context.AfterFunc(octx, func() { _ = cl.Close() })
	inner, err := ncssh.NewTransport(cl)
	if !stopOpen() && err == nil {
		// The timeout (or cancellation) closed the connection just as
		// the subsystem started: treat it as the timeout it was.
		err = octx.Err()
	}
	ocancel()
	if err != nil {
		_ = cl.Close()
		c.noteEnded(ctx, 0, "")
		switch {
		case ctx.Err() != nil:
			return nil, &Error{Kind: KindCanceled, Op: "netconf subsystem",
				Msg: "the operation was cancelled while the NETCONF SSH subsystem was being opened; the connection was dropped.", Err: err}
		case octx.Err() != nil:
			return nil, &Error{Kind: KindTimeout, Op: "netconf subsystem", SessionMayBeStuck: true,
				Msg: fmt.Sprintf("the switch did not answer the request for the NETCONF SSH subsystem within %s; the connection was dropped. %s", c.settings.RPCTimeout, stuckSessionAdvice), Err: err}
		}
		return nil, &Error{Kind: KindSessionLimit, Op: "netconf subsystem",
			Msg: "the switch did not start the NETCONF SSH subsystem. " + sessionLimitAdvice, Err: err}
	}

	s := &session{c: c, ssh: cl, stopKA: func() {}}
	tr := &guardedTransport{
		inner: inner,
		guard: c.newGuard(),
		onSend: func(m []byte) {
			c.log.Debug(ctx, "fsnetconf send", map[string]any{"session_id": s.logID.Load(), "bytes": len(m), "xml": redactXML(m)})
		},
		onRecv: func(m []byte) {
			c.log.Debug(ctx, "fsnetconf recv", map[string]any{"session_id": s.logID.Load(), "bytes": len(m), "xml": redactXML(m)})
		},
	}

	// nemith's hello exchange does not take a context; drop the connection
	// if ours is cancelled meanwhile. nemith's own hello timeout closes only
	// the SSH channel, under the transport's mutex, which a write blocked on
	// a switch that stopped reading would hold; so also drop the connection
	// at the timeout (a little after nemith's, so its timeout error wins).
	hctx, hcancel := context.WithTimeout(ctx, c.settings.RPCTimeout+time.Second)
	stop := context.AfterFunc(hctx, func() { _ = cl.Close() })
	nc, err := ncnetconf.NewSession(tr,
		ncnetconf.WithHelloTimeout(c.settings.RPCTimeout),
		ncnetconf.WithLogger(slog.New(slog.DiscardHandler)),
		ncnetconf.WithCapability(ncnetconf.CapNetConf10, ncnetconf.CapNetConf11),
	)
	stop()
	helloExpired := errors.Is(hctx.Err(), context.DeadlineExceeded)
	hcancel()
	if err != nil {
		_ = cl.Close()
		c.noteEnded(ctx, 0, "")
		var ge *GuardError
		switch {
		case errors.As(err, &ge):
			return nil, &Error{Kind: KindGuard, Op: "hello", Msg: "the wire guard refused the client hello (a bug).", Err: err}
		case ctx.Err() != nil:
			return nil, &Error{Kind: KindCanceled, Op: "hello", Msg: "the operation was cancelled during the hello exchange; the connection was dropped.", Err: err}
		case errors.Is(err, ncnetconf.ErrHandshakeTimeout) || errors.Is(err, context.DeadlineExceeded) || helloExpired:
			return nil, &Error{Kind: KindTimeout, Op: "hello", SessionMayBeStuck: true,
				Msg: fmt.Sprintf("no NETCONF hello from the switch within %s; the connection was dropped. %s", c.settings.RPCTimeout, stuckSessionAdvice), Err: err}
		default:
			return nil, &Error{Kind: KindSessionLimit, Op: "hello",
				Msg: fmt.Sprintf("the switch closed the NETCONF channel %.1fs after the SSH login, without completing the hello exchange. %s",
					time.Since(start).Seconds(), sessionLimitAdvice), Err: err}
		}
	}
	s.nc = nc
	s.info = capabilityInfo(nc)
	s.logID.Store(s.info.SessionID)
	s.stopKA = sshdial.StartKeepalive(cl, c.keepalive(), func(err error) {
		c.log.Warn(ctx, "fsnetconf keepalive failed", map[string]any{"session_id": s.info.SessionID, "error": err.Error()})
	})

	// netconf-state: other sessions and datastore locks.
	data, err := s.get(ctx, fsmodel.FilterNetconfState())
	if err != nil {
		s.close(ctx)
		return nil, err
	}
	if data.NetconfState == nil {
		s.close(ctx)
		return nil, &Error{Kind: KindProtocol, Op: "get netconf-state", SessionID: s.info.SessionID,
			Msg: "the reply to the netconf-state read did not contain <netconf-state>; cannot check for other sessions, so stopping."}
	}
	ownListed := false
	for _, sess := range data.NetconfState.Sessions {
		if sess.ID == s.info.SessionID {
			ownListed = true
			continue
		}
		s.info.OtherSessions = append(s.info.OtherSessions, sess)
	}
	sort.Slice(s.info.OtherSessions, func(i, j int) bool { return s.info.OtherSessions[i].ID < s.info.OtherSessions[j].ID })
	if !ownListed {
		s.info.Warnings = append(s.info.Warnings, fmt.Sprintf("netconf-state does not list our own session %d", s.info.SessionID))
	}
	for _, ds := range data.NetconfState.Datastores {
		if ds.Lock == nil {
			continue
		}
		// Lock != nil means locked, even when no holder is named (a partial
		// lock, RFC 6022).
		switch ds.Name {
		case "candidate":
			s.info.CandidateLocked, s.info.CandidateLockedBy = true, ds.Lock.LockedBySession
		case "running":
			s.info.RunningLocked, s.info.RunningLockedBy = true, ds.Lock.LockedBySession
		}
	}

	c.log.Debug(ctx, "fsnetconf session open", map[string]any{
		"session_id":          s.info.SessionID,
		"confirmed_commit":    s.info.ConfirmedCommit,
		"other_sessions":      sessionIDs(s.info.OtherSessions),
		"candidate_locked":    s.info.CandidateLocked,
		"candidate_locked_by": s.info.CandidateLockedBy,
		"running_locked":      s.info.RunningLocked,
		"running_locked_by":   s.info.RunningLockedBy,
		"ms":                  (time.Since(start) - gap).Milliseconds(),
		"waited_ms":           gap.Milliseconds(),
	})

	if len(s.info.OtherSessions) > 0 {
		msg := fmt.Sprintf("NETCONF session(s) %v are open on the switch besides ours (%d). They may be your other automation, "+
			"a second Terraform run, or a session abandoned after a timeout. Sessions are identified by id only: "+
			"FSOS reports every username as \"NETCONF\".", sessionIDs(s.info.OtherSessions), s.info.SessionID)
		if hint := c.endedHint(sessionIDs(s.info.OtherSessions)); hint != "" {
			msg += " " + hint
		}
		if strictOthers && c.settings.OnOtherSessions == OtherSessionsError {
			s.close(ctx)
			return nil, &Error{Kind: KindOtherSessions, Op: "session open", SessionID: s.info.SessionID,
				Msg: msg + " on_other_sessions = \"error\": stopping without changing anything. Set on_other_sessions = \"warn\" to continue anyway."}
		}
		s.info.Warnings = append(s.info.Warnings, msg)
		c.log.Warn(ctx, "fsnetconf other sessions", map[string]any{"session_id": s.info.SessionID, "other_sessions": sessionIDs(s.info.OtherSessions)})
	}
	return s, nil
}

// capabilityInfo extracts what the provider needs from the server hello.
func capabilityInfo(nc *ncnetconf.Session) SessionInfo {
	info := SessionInfo{SessionID: nc.SessionID()}
	caps := nc.ServerCaps()
	for c := range caps.All() {
		if strings.HasPrefix(c, capPrefix) {
			info.ProtocolCapabilities = append(info.ProtocolCapabilities, c)
		} else {
			info.ModuleCapabilityCount++
		}
	}
	sort.Strings(info.ProtocolCapabilities)
	switch {
	case caps.Has(capConfirmed11):
		info.ConfirmedCommit = "1.1"
	case caps.Has(capConfirmed10):
		info.ConfirmedCommit = "1.0"
	}
	info.Candidate = caps.Has(capCandidate)
	info.RollbackOnError = caps.Has(capRollbackOnError)
	info.Validate = caps.Has(capValidate11) || caps.Has(capValidate10)
	info.WritableRunning = caps.Has(capWritableRunning)
	info.Startup = caps.Has(capStartup)
	if caps.Has(ncnetconf.CapNetConf10) {
		info.BaseVersions = append(info.BaseVersions, "1.0")
	}
	if caps.Has(ncnetconf.CapNetConf11) {
		info.BaseVersions = append(info.BaseVersions, "1.1")
	}
	return info
}

func sessionIDs(ss []fsmodel.Session) []uint64 {
	ids := make([]uint64, 0, len(ss))
	for _, s := range ss {
		ids = append(ids, s.ID)
	}
	return ids
}

// getConfig reads ds with a subtree filter, checked first.
func (s *session) getConfig(ctx context.Context, ds Datastore, filter string) (*fsmodel.Data, []byte, error) {
	if err := s.c.policy.CheckReadFilter([]byte(filter)); err != nil {
		return nil, nil, &Error{Kind: KindGuard, Op: "get-config", SessionID: s.info.SessionID,
			Msg: "the read filter is not allowed, so nothing was sent.", Err: err}
	}
	var reply dataReply
	req := rpc.GetConfig{Source: rpc.Datastore(ds), Filter: rpc.SubtreeFilter(filter)}
	if err := s.exec(ctx, "get-config", string(ds), true, req, &reply, false); err != nil {
		return nil, nil, err
	}
	if reply.XML == nil {
		return nil, nil, noDataError("get-config", s.info.SessionID)
	}
	data, err := fsmodel.ParseData(reply.XML)
	if err != nil {
		return nil, nil, &Error{Kind: KindProtocol, Op: "get-config", SessionID: s.info.SessionID,
			Msg: "could not parse the switch's reply (the raw reply is in the debug log, `fsnetconf recv`).", Err: err}
	}
	return data, reply.XML, nil
}

// get runs <get> with a netconf-state filter.
func (s *session) get(ctx context.Context, filter string) (*fsmodel.Data, error) {
	var reply dataReply
	req := &rpc.Get{Filter: rpc.SubtreeFilter(filter)}
	if err := s.exec(ctx, "get", "", true, req, &reply, false); err != nil {
		return nil, err
	}
	if reply.XML == nil {
		return nil, noDataError("get", s.info.SessionID)
	}
	data, err := fsmodel.ParseData(reply.XML)
	if err != nil {
		return nil, &Error{Kind: KindProtocol, Op: "get", SessionID: s.info.SessionID,
			Msg: "could not parse the switch's reply (the raw reply is in the debug log, `fsnetconf recv`).", Err: err}
	}
	return data, nil
}

// noDataError: a reply to a read without <data>. Parsing it as empty would
// read as "nothing exists" (a delete would verify as done, a "must not
// exist" precondition would pass), so it is an error.
func noDataError(op string, sid uint64) *Error {
	return &Error{Kind: KindProtocol, Op: op, SessionID: sid,
		Msg: "the switch's reply had no <data> element; it is not treated as \"nothing found\" (the raw reply is in the debug log, `fsnetconf recv`)."}
}

// okRPC runs an operation whose reply must be <ok/>.
func (s *session) okRPC(ctx context.Context, op, ds string, req any) error {
	var reply rpc.OkReply
	return s.exec(ctx, op, ds, false, req, &reply, true)
}

// exec sends one RPC with the RPC timeout and classifies any failure. On a
// timeout or cancellation the connection is dropped at once (no
// <close-session>, which would queue behind the stuck request) and never
// re-opened.
func (s *session) exec(ctx context.Context, op, ds string, isRead bool, req any, reply any, wantOK bool) error {
	if s.broken || s.closed {
		return &Error{Kind: KindProtocol, Op: op, SessionID: s.info.SessionID, Msg: "the session is no longer open (internal error)."}
	}
	if err := ctx.Err(); err != nil {
		// Cancelled (Ctrl-C) between RPCs: nothing is sent and the session is
		// still in a known state, so the caller can still clean up and end it
		// with <close-session> (see cleanupContext) instead of abandoning it.
		return &Error{Kind: KindCanceled, Op: op, SessionID: s.info.SessionID,
			Msg: fmt.Sprintf("the operation was cancelled before <%s> was sent; it was not sent.", op), Err: err}
	}
	rctx, cancel := context.WithTimeout(ctx, s.c.settings.RPCTimeout)
	defer cancel()

	start := time.Now()
	err := s.nc.Exec(rctx, req, reply)
	ms := time.Since(start).Milliseconds()
	s.rpcs++
	if isRead {
		s.reads++
	}
	fields := map[string]any{"session_id": s.info.SessionID, "op": op, "ms": ms}
	if ds != "" {
		fields["datastore"] = ds
	}
	if isRead {
		// Every read is built with a filter and the wire guard refuses one
		// without; this field makes that visible in the debug log.
		fields["filter"] = "present"
	}

	if err == nil {
		if ok, isOK := reply.(*rpc.OkReply); wantOK && isOK && !bool(ok.OK) {
			fields["result"] = "no <ok/>"
			s.c.log.Debug(ctx, "fsnetconf rpc", fields)
			return &Error{Kind: KindProtocol, Op: op, SessionID: s.info.SessionID, Msg: "the switch replied without <ok/>."}
		}
		fields["result"] = "ok"
		s.c.log.Debug(ctx, "fsnetconf rpc", fields)
		return nil
	}

	var (
		ge      *GuardError
		rpcErrs ncnetconf.RPCErrors
	)
	switch {
	case errors.As(err, &ge):
		fields["result"] = "refused by wire guard"
		s.c.log.Warn(ctx, "fsnetconf rpc", fields)
		return &Error{Kind: KindGuard, Op: op, SessionID: s.info.SessionID, Msg: "nothing was sent.", Err: err}
	case errors.As(err, &rpcErrs):
		fields["result"] = "rpc-error"
		fields["error"] = rpcErrs.Error()
		s.c.log.Debug(ctx, "fsnetconf rpc", fields)
		return &Error{Kind: KindRPC, Op: op, SessionID: s.info.SessionID, Msg: "the switch answered with an error: " + formatRPCErrors(rpcErrs), Err: rpcErrs}
	case ctx.Err() != nil:
		fields["result"] = "cancelled"
		s.c.log.Warn(ctx, "fsnetconf rpc", fields)
		s.abort(ctx, "operation cancelled during "+op)
		return &Error{Kind: KindCanceled, Op: op, SessionID: s.info.SessionID, SessionMayBeStuck: true,
			Msg: fmt.Sprintf("the operation was cancelled while waiting for <%s>; the connection was dropped without <close-session>. %s", op, stuckSessionAdvice), Err: err}
	case errors.Is(rctx.Err(), context.DeadlineExceeded):
		fields["result"] = "timeout"
		s.c.log.Warn(ctx, "fsnetconf rpc", fields)
		s.abort(ctx, "timeout during "+op)
		return &Error{Kind: KindTimeout, Op: op, SessionID: s.info.SessionID, SessionMayBeStuck: true,
			Msg: fmt.Sprintf("no reply to <%s> within %s. The connection was dropped without <close-session> (it would queue behind the stuck request). "+
				"The switch may keep session %d, and its slot, for a while. %s", op, s.c.settings.RPCTimeout, s.info.SessionID, stuckSessionAdvice), Err: err}
	case errors.Is(err, ncnetconf.ErrClosed) || errors.Is(err, io.EOF):
		fields["result"] = "connection closed"
		s.c.log.Warn(ctx, "fsnetconf rpc", fields)
		s.abort(ctx, "connection closed during "+op)
		return &Error{Kind: KindProtocol, Op: op, SessionID: s.info.SessionID,
			Msg: fmt.Sprintf("the switch closed the connection while <%s> was pending.", op), Err: err}
	default:
		fields["result"] = "error"
		fields["error"] = err.Error()
		s.c.log.Warn(ctx, "fsnetconf rpc", fields)
		s.abort(ctx, "error during "+op)
		return &Error{Kind: KindProtocol, Op: op, SessionID: s.info.SessionID, SessionMayBeStuck: true,
			Msg: fmt.Sprintf("<%s> failed and the connection was dropped. %s", op, stuckSessionAdvice), Err: err}
	}
}

// close ends the session with <close-session> and closes the connection.
// It never fails the caller's operation by itself; the result is logged and
// returned for callers that want to report it.
func (s *session) close(ctx context.Context) error {
	if s.closed || s.broken {
		return nil
	}
	ctx, cancel := cleanupContext(ctx)
	defer cancel()
	err := s.okRPC(ctx, "close-session", "", closeSession{})
	how := "close-session ok"
	if err != nil {
		how = "close-session failed: " + err.Error()
	}
	s.closed = true
	s.stopKA()
	s.teardown()
	if err == nil {
		s.c.noteEnded(ctx, s.info.SessionID, "ended with <close-session>")
	} else {
		s.c.noteEnded(ctx, s.info.SessionID, "ended after a failed <close-session>")
	}
	s.c.log.Debug(ctx, "fsnetconf session closed", map[string]any{
		"session_id": s.info.SessionID, "how": how, "rpcs": s.rpcs, "reads": s.reads, "reads_with_filter": s.reads,
	})
	return err
}

// cleanupTimeout bounds the clean-up RPCs (discard our edit, unlock,
// close-session) that still run after the operation was cancelled.
const cleanupTimeout = 5 * time.Second

// cleanupContext returns ctx itself while it is live. Once it is cancelled
// (Ctrl-C), it returns a context that keeps ctx's values (for logging) but
// not its cancellation, bounded by cleanupTimeout, so a session in a known
// state can still be ended with <close-session> rather than abandoned:
// abandoned sessions can hold every NETCONF slot of the switch and lock
// NETCONF out. A clean-up RPC that does not answer in time is dropped like
// any other.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() == nil {
		return ctx, func() {}
	}
	return context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
}

// abort drops the connection without sending anything.
func (s *session) abort(ctx context.Context, reason string) {
	if s.broken {
		return
	}
	s.broken = true
	s.stopKA()
	_ = s.ssh.Close()
	s.teardown()
	s.c.noteEnded(ctx, s.info.SessionID, "dropped without <close-session>")
	s.c.log.Warn(ctx, "fsnetconf session dropped", map[string]any{"session_id": s.info.SessionID, "reason": reason, "rpcs": s.rpcs})
}

// teardown stops nemith's goroutines and closes the SSH connection to the
// switch. nemith's Session.Close always tries to send <close-session>
// first; with an already-cancelled context its send loop drops the message
// instead of writing it (nemith v0.0.4 session.go: sendLoop checks the
// request's context before writing), so this sends nothing: the switch
// never sees a second <close-session>.
func (s *session) teardown() {
	if s.nc != nil {
		cctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = s.nc.Close(cctx)
	}
	_ = s.ssh.Close()
}

func formatRPCErrors(errs ncnetconf.RPCErrors) string {
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		p := fmt.Sprintf("%s/%s", e.Type, e.Tag)
		if e.Path != "" {
			p += " at " + strings.TrimSpace(e.Path)
		}
		if e.Message != "" {
			p += ": " + strings.TrimSpace(e.Message)
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "; ")
}

// lockHolder returns the session-id in an rpc-error's <error-info>, if any
// (RFC 6241 section 7.5: lock-denied names the holder; 0 means a non-NETCONF
// entity or, on some servers, a dirty candidate).
func lockHolder(err error) (tag string, holder uint64, found bool) {
	var rpcErrs ncnetconf.RPCErrors
	if !errors.As(err, &rpcErrs) {
		return "", 0, false
	}
	for _, e := range rpcErrs {
		tag = string(e.Tag)
		var info struct {
			SessionID *uint64 `xml:"session-id"`
		}
		if len(e.Info) > 0 && xml.Unmarshal(append(append([]byte("<i>"), e.Info...), []byte("</i>")...), &info) == nil && info.SessionID != nil {
			return tag, *info.SessionID, true
		}
	}
	return tag, 0, false
}
