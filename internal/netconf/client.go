package netconf

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/sandbox"
)

// Client runs provider operations against the switch, one NETCONF session per
// operation, one at a time. Create one per provider configuration.
type Client struct {
	dialer   Dialer
	policy   *sandbox.Policy
	settings Settings
	log      Logger

	// mu is held for the whole of every operation, so at most one session is
	// open at any moment. Terraform calls resources in
	// parallel; they queue here.
	mu sync.Mutex

	// endedMu guards ended: the sessions this client ended recently, so
	// that a session the switch still lists after we ended it is named as
	// ours, not as someone else's.
	endedMu sync.Mutex
	ended   map[uint64]endedSession
	// lastEnded is when the client's latest session ended (SessionGap).
	lastEnded time.Time

	// writes counts the Write calls that got as far as opening a
	// session, successful or not. A copy of the switch's data read
	// before a write is out of date after it (batch_reads).
	writes atomic.Uint64
}

// Writes returns how many writes this client has attempted so far. A
// caller that keeps data it read can compare the count to know whether a
// write may have changed the switch since.
func (c *Client) Writes() uint64 { return c.writes.Load() }

// endedSession is when and how this client ended one of its sessions.
type endedSession struct {
	at  time.Time
	how string
}

// recentlyEndedWindow is how long an ended session is remembered.
const recentlyEndedWindow = 5 * time.Minute

// noteEnded records that this client ended session id, or, with id 0, a
// connection that never became a session; both start the SessionGap.
func (c *Client) noteEnded(ctx context.Context, id uint64, how string) {
	c.endedMu.Lock()
	defer c.endedMu.Unlock()
	c.lastEnded = time.Now()
	if f := c.settings.SessionEndFile; f != "" {
		if err := os.WriteFile(f, []byte(c.lastEnded.UTC().Format(time.RFC3339Nano)+"\n"), 0o600); err != nil {
			c.log.Warn(ctx, "fsnetconf could not record the session end", map[string]any{"file": f, "error": err.Error()})
		}
	}
	if id == 0 {
		return
	}
	if c.ended == nil {
		c.ended = map[uint64]endedSession{}
	}
	now := time.Now()
	for k, e := range c.ended {
		if now.Sub(e.at) > recentlyEndedWindow {
			delete(c.ended, k)
		}
	}
	c.ended[id] = endedSession{at: now, how: how}
}

// endedHint explains which of ids are sessions this client ended recently:
// the switch had not finished ending them yet. Session ids are reused, but
// not while the switch still lists the old session.
// It returns "" if none are.
func (c *Client) endedHint(ids []uint64) string {
	c.endedMu.Lock()
	defer c.endedMu.Unlock()
	var parts []string
	for _, id := range ids {
		if e, ok := c.ended[id]; ok && time.Since(e.at) <= recentlyEndedWindow {
			parts = append(parts, fmt.Sprintf("%d (%s %.1fs earlier)", id, e.how, time.Since(e.at).Seconds()))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("Session(s) %s were opened by this provider in this run and ended by it: the switch still lists them, so it had not "+
		"finished ending them when this one started, although the provider waits %s after a session ends.",
		strings.Join(parts, ", "), c.sessionGap())
}

// NewClient validates the settings and returns a client. It does not
// connect.
func NewClient(d Dialer, p *sandbox.Policy, s Settings, log Logger) (*Client, error) {
	if d == nil {
		return nil, errors.New("netconf: no dialer")
	}
	if p == nil {
		return nil, errors.New("netconf: no policy")
	}
	if log == nil {
		log = nopLogger{}
	}
	if s.RPCTimeout == 0 {
		s.RPCTimeout = DefaultRPCTimeout
	}
	if s.RPCTimeout < time.Second {
		return nil, fmt.Errorf("netconf: rpc timeout %s is too short", s.RPCTimeout)
	}
	if s.ConfirmTimeout == 0 {
		s.ConfirmTimeout = DefaultConfirmTimeout
	}
	if s.ConfirmTimeout < MinConfirmTimeout || s.ConfirmTimeout > MaxConfirmTimeout || s.ConfirmTimeout%time.Second != 0 {
		return nil, fmt.Errorf("netconf: confirm timeout %s must be whole seconds between %s and %s", s.ConfirmTimeout, MinConfirmTimeout, MaxConfirmTimeout)
	}
	switch s.OnOtherSessions {
	case "":
		s.OnOtherSessions = OtherSessionsError
	case OtherSessionsError, OtherSessionsWarn:
	default:
		return nil, fmt.Errorf("netconf: on_other_sessions %q must be %q or %q", s.OnOtherSessions, OtherSessionsError, OtherSessionsWarn)
	}
	switch s.Leftover {
	case "":
		s.Leftover = LeftoverDiscard
	case LeftoverDiscard, LeftoverStop:
	default:
		return nil, fmt.Errorf("netconf: leftover_candidate_changes %q must be %q or %q", s.Leftover, LeftoverDiscard, LeftoverStop)
	}
	switch s.TestSkipConfirm {
	case "":
		s.TestSkipConfirm = SkipConfirmOff
	case SkipConfirmOff:
	case SkipConfirmDrop, SkipConfirmWait:
		if os.Getenv(SkipConfirmEnvVar) != "1" {
			return nil, fmt.Errorf("netconf: test_skip_confirm %q also needs the environment variable %s=1", s.TestSkipConfirm, SkipConfirmEnvVar)
		}
	default:
		return nil, fmt.Errorf("netconf: test_skip_confirm %q must be off, drop or wait", s.TestSkipConfirm)
	}
	if s.SkipConfirmWaitExtraOverride < 0 || s.KeepaliveIntervalOverride < 0 || s.RevertSettleWaitOverride < 0 || s.SessionGapOverride < 0 {
		return nil, errors.New("netconf: negative test override")
	}
	// confirm-timeout is sent in whole seconds.
	if s.SkipConfirmWaitTimeoutOverride < 0 || s.SkipConfirmWaitTimeoutOverride%time.Second != 0 {
		return nil, fmt.Errorf("netconf: skip-confirm wait timeout %s must be whole seconds", s.SkipConfirmWaitTimeoutOverride)
	}
	return &Client{dialer: d, policy: p, settings: s, log: log}, nil
}

// Policy returns the write policy the client enforces.
func (c *Client) Policy() *sandbox.Policy { return c.policy }

// Settings returns the effective settings (defaults filled in).
func (c *Client) Settings() Settings { return c.settings }

func (c *Client) keepalive() time.Duration {
	if c.settings.KeepaliveIntervalOverride > 0 {
		return c.settings.KeepaliveIntervalOverride
	}
	return KeepaliveInterval
}

func (c *Client) waitTimeout() time.Duration {
	if c.settings.SkipConfirmWaitTimeoutOverride > 0 {
		return c.settings.SkipConfirmWaitTimeoutOverride
	}
	return SkipConfirmWaitTimeout
}

func (c *Client) sessionGap() time.Duration {
	if c.settings.SessionGapOverride > 0 {
		return c.settings.SessionGapOverride
	}
	return SessionGap
}

// lastSessionEnd is when the latest session to the switch ended, as far as
// the client knows: one of its own, or one another provider process
// recorded in SessionEndFile. Zero if none.
func (c *Client) lastSessionEnd(ctx context.Context) time.Time {
	c.endedMu.Lock()
	last := c.lastEnded
	c.endedMu.Unlock()
	f := c.settings.SessionEndFile
	if f == "" {
		return last
	}
	b, err := os.ReadFile(f)
	if errors.Is(err, fs.ErrNotExist) {
		return last
	}
	var t time.Time
	if err == nil {
		t, err = time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	}
	if err != nil {
		// Perhaps being written by another process: wait the whole gap.
		c.log.Debug(ctx, "fsnetconf session end record unreadable", map[string]any{"file": f, "error": err.Error()})
		return time.Now()
	}
	if t.After(last) {
		return t
	}
	return last
}

// waitSessionGap waits, before a new session, until SessionGap has passed
// since the previous session ended. It returns the time waited,
// or an error if ctx ends first.
func (c *Client) waitSessionGap(ctx context.Context) (time.Duration, error) {
	last := c.lastSessionEnd(ctx)
	if last.IsZero() {
		return 0, nil
	}
	// At most the whole gap, even if the record is in the future (the
	// clock was set back).
	wait := min(c.sessionGap()-time.Since(last), c.sessionGap())
	if wait <= 0 {
		return 0, nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-t.C:
		return wait, nil
	}
}

func (c *Client) revertSettleWait() time.Duration {
	if c.settings.RevertSettleWaitOverride > 0 {
		return c.settings.RevertSettleWaitOverride
	}
	return RevertSettleWait
}

func (c *Client) waitExtra() time.Duration {
	if c.settings.SkipConfirmWaitExtraOverride > 0 {
		return c.settings.SkipConfirmWaitExtraOverride
	}
	return SkipConfirmWaitExtra
}

// newGuard builds the wire guard for one session.
func (c *Client) newGuard() *wireGuard {
	g := &wireGuard{
		policy:          c.policy,
		lockRunning:     c.settings.LockRunning,
		saveToStartup:   c.settings.SaveToStartup,
		confirmTimeouts: map[int64]bool{int64(c.settings.ConfirmTimeout / time.Second): true},
	}
	if c.settings.TestSkipConfirm == SkipConfirmWait {
		g.confirmTimeouts[int64(c.waitTimeout()/time.Second)] = true
	}
	return g
}

// Read opens a session, calls fn, and closes the session, holding the
// client's mutex throughout. fn must not keep the ReadSession.
func (c *Client) Read(ctx context.Context, fn func(ctx context.Context, s ReadSession) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	s, err := c.openSession(ctx, true)
	if err != nil {
		return err
	}
	defer s.close(ctx)
	return fn(ctx, readSession{s: s})
}

// SessionInfo opens a session, returns what was found at open, and closes
// it. Unlike Read and Write, it does not fail when other sessions are open:
// reporting them is its purpose (the fsnetconf_session_info data source),
// and it only reads netconf-state. They are listed in OtherSessions and a
// warning.
func (c *Client) SessionInfo(ctx context.Context) (SessionInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	s, err := c.openSession(ctx, false)
	if err != nil {
		return SessionInfo{}, err
	}
	info := s.info
	s.close(ctx)
	return info, nil
}

// readSession is the ReadSession handed to Read callbacks.
type readSession struct{ s *session }

func (r readSession) Info() SessionInfo { return r.s.info }

func (r readSession) GetConfig(ctx context.Context, ds Datastore, filter string) (*fsmodel.Data, []byte, error) {
	if ds != Running && ds != Candidate {
		return nil, nil, &Error{Kind: KindGuard, Op: "get-config", Msg: fmt.Sprintf("datastore %q is never read", ds)}
	}
	return r.s.getConfig(ctx, ds, filter)
}
