// Package netconf is the provider's only way to talk to the switch. It wraps
// nemith.io/netconf behind a small API and enforces the session and
// transaction rules and the guard rails:
//
//   - one NETCONF session per provider operation, and at most one open at any
//     moment (a mutex held for the whole operation);
//   - every RPC has a timeout; on timeout the connection is dropped (no
//     <close-session>, which would queue behind the stuck request), and the
//     error says a session may be stuck on the switch;
//   - no automatic retries or reconnects, ever;
//   - at every session open, netconf-state is read and other sessions are
//     reported (identified by session-id only);
//   - reads always carry a subtree filter checked by sandbox.CheckReadFilter;
//   - writes go only to <candidate>, inside one locked transaction ending in
//     a confirmed commit (write.go), with the edit checked by
//     sandbox.CheckEditConfig;
//   - a WIRE GUARD sits between nemith and the SSH channel and inspects the
//     bytes of every outgoing message. It refuses anything not on its
//     allowlist (copy-config, delete-config, kill-session, any write to
//     running or startup, <persist>, an unfiltered read, ...), so even a bug
//     in this package cannot send them. The one exception is
//     save_to_startup: a <copy-config> of running to startup, right after
//     this session's confirming commit.
package netconf

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
)

// Datastore names a NETCONF configuration datastore the provider may read.
type Datastore string

const (
	Running   Datastore = "running"
	Candidate Datastore = "candidate"
)

// Dialer opens the SSH connection to the switch. *sshdial.Dialer implements
// it.
type Dialer interface {
	Dial(ctx context.Context) (*ssh.Client, error)
}

// OtherSessionsPolicy says what to do when netconf-state lists a session
// other than our own at session open.
type OtherSessionsPolicy string

const (
	OtherSessionsError OtherSessionsPolicy = "error"
	OtherSessionsWarn  OtherSessionsPolicy = "warn"
)

// LeftoverPolicy says what to do about uncommitted changes already in the
// shared candidate datastore before a write: "discard" (the default) or
// "stop".
type LeftoverPolicy string

const (
	// LeftoverDiscard: after taking the candidate lock, always send
	// <discard-changes>, so the candidate equals running and the commit
	// carries only this transaction's edit. Leftovers found on the objects
	// being changed are reported as a warning. Never while another NETCONF
	// session is open, whose work in progress the candidate may hold: then
	// the write stops before locking anything (KindLeftover).
	LeftoverDiscard LeftoverPolicy = "discard"
	// LeftoverStop: compare candidate and running for the objects being
	// changed; if they differ, stop with an error and change nothing.
	// Limitation: leftovers on OTHER objects cannot be seen without an
	// unfiltered read, and would be committed with our edit. RFC 6241
	// section 7.5 says the lock must be refused while the candidate is dirty,
	// which would prevent that; whether FSOS does so is not known.
	LeftoverStop LeftoverPolicy = "stop"
)

// SkipConfirmMode is the rollback test hook: it leaves a confirmed commit
// unconfirmed on purpose, to show that the switch reverts it. It is only
// honoured when the environment variable FSNETCONF_TEST_SKIP_CONFIRM is "1".
type SkipConfirmMode string

const (
	SkipConfirmOff SkipConfirmMode = "off"
	// SkipConfirmDrop: after the confirmed commit, close the session without
	// confirming. The switch must revert because the session ended.
	SkipConfirmDrop SkipConfirmMode = "drop"
	// SkipConfirmWait: use a short confirm-timeout, keep the session open and
	// idle (SSH keepalives only) for timeout + extra, then read back in the
	// same session and report whether the switch reverted.
	SkipConfirmWait SkipConfirmMode = "wait"
)

// SkipConfirmEnvVar must be "1" for a SkipConfirmMode other than off.
const SkipConfirmEnvVar = "FSNETCONF_TEST_SKIP_CONFIRM"

// Limits for Settings.ConfirmTimeout (default 120 s, allowed 30-600 s).
const (
	DefaultRPCTimeout     = 60 * time.Second
	DefaultConfirmTimeout = 120 * time.Second
	MinConfirmTimeout     = 30 * time.Second
	MaxConfirmTimeout     = 600 * time.Second
	// SkipConfirmWaitTimeout and SkipConfirmWaitExtra are the "wait" hook's
	// confirm-timeout and additional idle time.
	SkipConfirmWaitTimeout = 30 * time.Second
	SkipConfirmWaitExtra   = 30 * time.Second
	// KeepaliveInterval is how often an open session sends SSH keepalives.
	KeepaliveInterval = 15 * time.Second
	// RevertSettleWait is how long the client waits, after the switch has
	// answered <close-session> for a session that left a confirmed commit
	// unconfirmed, before it opens a new session to check the revert. FSOS
	// answers <ok/> before the session has really ended: a second later it
	// can still list the session, and running still hold the change. A new
	// session opened sooner overlaps with the old one on the switch (with
	// max-sessions 1 it may be refused), and reads the change before the
	// revert.
	RevertSettleWait = 10 * time.Second
	// SessionGap is the least time between the end of one session and the
	// request for the next (the netconf subsystem). FSOS answers
	// <close-session> before the session has ended: it still lists the old
	// session 0.8-1.0 s later, and has ended it by about 1.1 s. A session
	// opened sooner overlaps the old one on the switch (with max-sessions 1
	// it is refused), and the other-sessions check stops it.
	SessionGap = 1500 * time.Millisecond
)

// Settings tunes the client. The zero value of each field means its
// default.
type Settings struct {
	// RPCTimeout bounds every RPC, including the hello exchange.
	RPCTimeout time.Duration
	// ConfirmTimeout is the confirm-timeout of every confirmed commit
	// (MinConfirmTimeout..MaxConfirmTimeout).
	ConfirmTimeout time.Duration
	// OnOtherSessions: default OtherSessionsError.
	OnOtherSessions OtherSessionsPolicy
	// Leftover: default LeftoverDiscard.
	Leftover LeftoverPolicy
	// LockRunning also locks <running> during a write (RFC 6241 Appendix E).
	// Off by default.
	LockRunning bool
	// SkipValidate disables the <validate> step even if :validate is
	// advertised.
	SkipValidate bool
	// TestSkipConfirm: see SkipConfirmMode. Default off.
	TestSkipConfirm SkipConfirmMode
	// SaveToStartup copies running to startup (<copy-config>, RFC 6241
	// section 8.7) after every confirmed write, so the change survives a
	// reload. Only with it does the wire guard let that one <copy-config>
	// through.
	SaveToStartup bool

	// Test-only tuning of the "wait" hook and the keepalive; zero means the
	// constants above. Tests use seconds instead of a minute.
	SkipConfirmWaitTimeoutOverride time.Duration
	SkipConfirmWaitExtraOverride   time.Duration
	KeepaliveIntervalOverride      time.Duration
	RevertSettleWaitOverride       time.Duration
	// SessionGapOverride replaces SessionGap; tests against a server that
	// ends sessions at once use a millisecond.
	SessionGapOverride time.Duration

	// SessionEndFile, if set, is a file where the client records when its
	// last session ended, and reads when any client last did. Terraform
	// starts a new provider process for each stage of a command (plan,
	// apply), so this keeps SessionGap between processes too.
	// A record that cannot be read is taken as "just now" (the whole gap
	// is waited); one that cannot be written is logged. Neither fails an
	// operation. Empty: the client's own sessions only.
	SessionEndFile string
}

// Logger receives the client's log lines. The provider passes one that
// writes through tflog at debug level; fields never contain passwords.
type Logger interface {
	Debug(ctx context.Context, msg string, fields map[string]any)
	Warn(ctx context.Context, msg string, fields map[string]any)
}

// SessionInfo describes the session as found at open.
type SessionInfo struct {
	SessionID uint64
	// ProtocolCapabilities are the urn:ietf:params:netconf:* URIs from the
	// hello, sorted. ModuleCapabilityCount counts the rest.
	ProtocolCapabilities  []string
	ModuleCapabilityCount int
	// ConfirmedCommit is "1.1", "1.0" or "" (not advertised).
	ConfirmedCommit string
	Candidate       bool
	RollbackOnError bool
	Validate        bool
	WritableRunning bool
	Startup         bool
	BaseVersions    []string // "1.0", "1.1"
	// OtherSessions are sessions listed in netconf-state other than ours.
	OtherSessions []fsmodel.Session
	// CandidateLocked / RunningLocked: the datastore is locked (a global or
	// partial lock). CandidateLockedBy / RunningLockedBy: the session-id
	// holding a global lock; 0 when not locked or not known (partial lock).
	CandidateLocked   bool
	RunningLocked     bool
	CandidateLockedBy uint64
	RunningLockedBy   uint64
	// Warnings collected while opening (e.g. other sessions with policy
	// "warn").
	Warnings []string
}

// ReadSession is what a Read callback may do: filtered reads only.
type ReadSession interface {
	Info() SessionInfo
	// GetConfig reads ds with a subtree filter (the filter body, as built
	// by fsmodel). The filter is checked with sandbox.CheckReadFilter. It
	// returns the parsed data and the raw XML.
	GetConfig(ctx context.Context, ds Datastore, filter string) (*fsmodel.Data, []byte, error)
}

// Change is one write transaction: what Create, Update or Delete of one
// resource asks for.
type Change struct {
	// Summary names the change in logs and errors, e.g.
	// "fsnetconf_vlan 100: create".
	Summary string
	// Filter is a subtree filter (fsmodel builder) covering every object the
	// edit touches. The transaction compares candidate with running with it
	// before the edit, reads the "before" state with it, and reads back with
	// it after the confirmed commit. It must pass sandbox.CheckReadFilter.
	Filter string
	// Precondition, if set, is called with running (filtered) after the lock
	// is taken and before any edit; an error stops the transaction with
	// nothing changed. Example: "VLAN 100 must not exist yet".
	Precondition func(before *fsmodel.Data) error
	// Edit is the <config> body (fsmodel edit builder). Must pass
	// sandbox.CheckEditConfig.
	Edit string
	// Verify is called with running (filtered) read back after the confirmed
	// commit. Returning nil confirms the commit; an error reverts it. It must
	// compare after normalisation (the normalize package). Required.
	Verify func(after *fsmodel.Data) error
}

// Result reports a completed (confirmed) write.
type Result struct {
	SessionID uint64
	// Before is running (filtered) after the lock, before the edit.
	Before *fsmodel.Data
	// After is running (filtered) read back after the confirmed commit; it
	// passed Verify.
	After *fsmodel.Data
	// LeftoversOnTouchedObjects is true if, before the edit, the candidate
	// differed from running for the objects in Filter.
	LeftoversOnTouchedObjects bool
	// SavedToStartup is true if running was copied to startup after the
	// commit (Settings.SaveToStartup). When the setting is on and this is
	// false, the save failed and Warnings says why; the change itself is
	// committed either way.
	SavedToStartup bool
	// Warnings for Terraform to show (e.g. discarded leftovers, other
	// sessions).
	Warnings []string
	// Durations of the main steps, for timing measurements in the debug log.
	Timings map[string]time.Duration
}

// ErrorKind classifies an *Error.
type ErrorKind string

const (
	KindConfig ErrorKind = "config"
	// KindSessionLimit: the connection closed right after SSH login,
	// before a hello. That is what `netconf max-sessions` looks like when
	// another (possibly abandoned) session holds the slot.
	KindSessionLimit ErrorKind = "session-limit"
	KindConnect      ErrorKind = "connect"
	// KindTimeout: an RPC (or the hello) timed out; the connection was
	// dropped. A session may now be stuck on the switch.
	KindTimeout ErrorKind = "timeout"
	// KindCanceled: the operation's context was cancelled (e.g. Ctrl-C); the
	// connection was dropped.
	KindCanceled ErrorKind = "canceled"
	// KindCapability: the switch lacks a capability the operation needs.
	KindCapability ErrorKind = "capability"
	// KindOtherSessions: another session exists and OnOtherSessions is
	// "error".
	KindOtherSessions ErrorKind = "other-sessions"
	// KindLocked: the candidate (or running) is locked by another session.
	// Locks are never broken.
	KindLocked ErrorKind = "locked"
	// KindLeftover: leftover candidate changes and Leftover is "stop", or
	// the lock was refused with no holder (a dirty candidate).
	KindLeftover ErrorKind = "leftover-candidate"
	// KindGuard: a guard rail refused to send something. Nothing was sent.
	KindGuard ErrorKind = "guard"
	// KindPrecondition: Change.Precondition failed; nothing was changed.
	KindPrecondition ErrorKind = "precondition"
	// KindRPC: the switch answered with an rpc-error.
	KindRPC ErrorKind = "rpc-error"
	// KindVerify: read-back after the confirmed commit did not match, or
	// could not be read; the commit was not confirmed, and was reverted (see
	// Error.Revert).
	KindVerify ErrorKind = "verify"
	// KindSkipConfirm: a test_skip_confirm hook ran. Not a
	// failure of the switch, but the apply did not happen.
	KindSkipConfirm ErrorKind = "test-skip-confirm"
	// KindProtocol: something unexpected in the NETCONF exchange.
	KindProtocol ErrorKind = "protocol"
)

// Error is the error type returned by Client methods.
type Error struct {
	Kind ErrorKind
	// Op is the step that failed, e.g. "lock", "edit-config", "commit".
	Op string
	// Summary of the Change, if any.
	Change string
	// Msg is the explanation for the operator, including what to do next.
	Msg string
	// SessionID of the session involved, if known.
	SessionID uint64
	// SessionMayBeStuck is true after a timeout or a dropped connection.
	SessionMayBeStuck bool
	// Committed says whether a confirmed commit had been sent when the
	// failure happened ("no", "unknown", "confirmed-then-reverted", ...).
	Committed string
	// Revert describes the revert after a failed verification or a skip
	// hook: what was done and what the read-back showed.
	Revert string
	// Err is the underlying error, if any.
	Err error
}

func (e *Error) Error() string {
	s := fmt.Sprintf("netconf %s", e.Kind)
	if e.Change != "" {
		s += " (" + e.Change + ")"
	}
	if e.Op != "" {
		s += " during " + e.Op
	}
	s += ": " + e.Msg
	if e.Revert != "" {
		s += " Revert: " + e.Revert
	}
	if e.Err != nil {
		s += " [" + e.Err.Error() + "]"
	}
	return s
}

func (e *Error) Unwrap() error { return e.Err }

// IsKind reports whether err is an *Error of kind k.
func IsKind(err error, k ErrorKind) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == k
}
