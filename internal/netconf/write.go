package netconf

// The write transaction. One per Create, Update or Delete:
//
//	open session                     netconf-state, other sessions
//	lock <candidate>                 never break someone else's lock
//	read running + candidate         filtered to the objects being changed
//	discard-changes                  leftover_candidate_changes = "discard" (default)
//	                                 or stop if they differ ("stop")
//	precondition                     e.g. "VLAN 100 must not exist yet"
//	edit-config <candidate>          error-option rollback-on-error
//	validate <candidate>             if :validate is advertised
//	commit confirmed + timeout       never <persist>: the revert stays tied to this session
//	read back running (filtered) and verify
//	commit                           the confirming commit, same session
//	copy-config running -> startup   with save_to_startup only; a failure is
//	                                 a warning
//	unlock, close-session
//
// Failures:
//   - before the confirmed commit: discard our edit (we hold the lock),
//     unlock, close. Nothing was committed.
//   - verification fails after the confirmed commit: confirmed-commit 1.1
//     sends <cancel-commit/> and reads back; 1.0 closes the session (the
//     switch must revert, RFC 6241 section 8.4.1) and reads back in a fresh
//     session.
//     The path is chosen from the capability seen at session open. A fresh
//     session is only opened after a clean <close-session>: never after a
//     timeout or a dropped connection (never an automatic reconnect).
//   - a timeout or cancellation drops the connection: if a confirmed commit
//     was pending, the switch must revert because the session ended. If the
//     reply to the CONFIRMING commit is lost, nobody can tell whether the
//     change is confirmed, and the error says exactly that.
//   - "discard" with another NETCONF session open (on_other_sessions =
//     "warn"): stop before locking anything.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"nemith.io/netconf/rpc"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/fsmodel"
)

// Committed values for Error.Committed.
const (
	committedNo        = "no: nothing was committed"
	committedUnknown   = "unknown: the confirmed commit was sent but its reply was lost; if the switch applied it, it must revert because the session ended (RFC 6241 §8.4.1)"
	committedPending   = "pending: a confirmed commit was applied and not confirmed"
	committedConfirmed = "confirmed"
	// committedPendingLost: the connection was lost while our confirmed
	// commit waited for its confirming commit.
	committedPendingLost = "not confirmed: the confirmed commit was applied, then the session was lost before the confirming commit; " +
		"the switch must revert it because the session ended (RFC 6241 §8.4.1), at the latest when the confirm-timeout expires"
	// committedEndedUnconfirmed: we ended the session on purpose without
	// confirming.
	committedEndedUnconfirmed = "confirmed commit left unconfirmed; the session was ended so the switch reverts"
	// committedConfirmUnknown: the confirming commit was sent (or may have
	// been) and its reply was lost. Nobody can tell from here whether the
	// switch applied it.
	committedConfirmUnknown = "unknown: the confirming commit may have reached the switch, but its reply was lost. If the switch applied it, the change is in place for good; " +
		"if not, the switch must revert because the session ended (RFC 6241 §8.4.1), at the latest when the confirm-timeout expires"
	// After the switch refused the <commit> (runningAfterRefusedCommit):
	committedNoChecked      = "no: the switch refused the commit, and running read back unchanged"
	committedRefusedUnread  = "no, as the switch's refusal says (a refused commit changes nothing, RFC 6241 §8.3.4.1), but running could not be read back to check"
	committedRefusedChanged = "unknown: the switch refused the commit, yet running changed; check the switch on the CLI before running Terraform again"
)

// Write runs one write transaction for ch.
func (c *Client) Write(ctx context.Context, ch Change) (*Result, error) {
	if err := c.checkChange(ch); err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	c.writes.Add(1) // before anything: even a failed write may have changed the switch
	start := time.Now()
	s, err := c.openSession(ctx, true)
	if err != nil {
		return nil, withChange(err, ch.Summary, committedNo)
	}
	t := &txn{
		c: c, s: s, ch: ch,
		committed: committedNo,
		res: &Result{
			SessionID: s.info.SessionID,
			Warnings:  append([]string(nil), s.info.Warnings...),
			Timings:   map[string]time.Duration{"open": time.Since(start)},
		},
		step: time.Now(),
	}
	res, err := t.run(ctx)
	if res != nil {
		res.Timings["total"] = time.Since(start)
	}
	fields := map[string]any{
		"change": ch.Summary, "session_id": s.info.SessionID, "ok": err == nil, "ms": time.Since(start).Milliseconds(),
	}
	// Per-step durations, to see in the debug log where the time of one
	// commit cycle goes.
	for step, d := range t.res.Timings {
		fields["ms_"+step] = d.Milliseconds()
	}
	c.log.Debug(ctx, "fsnetconf write done", fields)
	return res, err
}

// checkChange validates a Change and runs both policy checks before
// anything is dialled, so the error is the clearest one.
func (c *Client) checkChange(ch Change) error {
	bad := func(msg string, err error) error {
		return &Error{Kind: KindGuard, Op: "prepare", Change: ch.Summary, Committed: committedNo, Msg: msg, Err: err}
	}
	switch {
	case ch.Summary == "":
		return bad("a change needs a summary (internal error).", nil)
	case strings.TrimSpace(ch.Filter) == "":
		return bad("a change needs a read filter covering the objects it touches (internal error).", nil)
	case strings.TrimSpace(ch.Edit) == "":
		return bad("a change needs an edit (internal error).", nil)
	case ch.Verify == nil:
		return bad("a change needs a Verify function (internal error).", nil)
	}
	if err := c.policy.CheckReadFilter([]byte(ch.Filter)); err != nil {
		return bad("the change's read filter is not allowed; nothing was sent.", err)
	}
	if err := c.policy.CheckEditConfig([]byte(ch.Edit)); err != nil {
		return bad("the edit is not allowed (protected, or not something the provider writes); nothing was sent.", err)
	}
	return nil
}

// save copies running to startup right after the confirming commit
// (save_to_startup). The change is
// committed whatever happens here, so a failure is a warning, not an
// error: the apply did what it was asked, and only the save is missing.
// Like every RPC, the save is never retried.
func (t *txn) save(ctx context.Context) {
	if !t.s.info.Startup {
		t.warn(ctx, "save_to_startup is on, but the switch does not advertise :startup (RFC 6241 §8.7), so running was not saved to startup. "+
			"The change is in running only and a reload would lose it: save the configuration on the switch.")
		return
	}
	err := t.s.okRPC(ctx, "copy-config", "startup", rpc.CopyConfig{Source: rpc.Running, Target: rpc.Startup})
	t.timed("save")
	if err != nil {
		t.warn(ctx, "The change is committed, but saving running to startup (save_to_startup) failed, so a reload would lose it: "+err.Error()+
			" Save the configuration on the switch, or make the next change with Terraform, which saves again.")
		return
	}
	t.res.SavedToStartup = true
}

// txn is the state of one write transaction.
type txn struct {
	c   *Client
	s   *session
	ch  Change
	res *Result

	lockedCandidate bool
	lockedRunning   bool
	// edited is set just BEFORE edit-config is sent: if its reply is lost,
	// the candidate may hold our edit.
	edited bool
	// rawBefore is running's copy of the change's objects, read under the
	// lock before the edit; the candidate equals it until the edit.
	rawBefore []byte
	committed string
	step      time.Time
}

// timed records the time since the previous step under name.
func (t *txn) timed(name string) {
	now := time.Now()
	t.res.Timings[name] = now.Sub(t.step)
	t.step = now
}

func (t *txn) warn(ctx context.Context, msg string) {
	t.res.Warnings = append(t.res.Warnings, msg)
	t.c.log.Warn(ctx, "fsnetconf write warning", map[string]any{"change": t.ch.Summary, "session_id": t.s.info.SessionID, "warning": msg})
}

func (t *txn) run(ctx context.Context) (*Result, error) {
	info := t.s.info
	own := info.SessionID

	// Capabilities (from the hello).
	if !info.Candidate || info.ConfirmedCommit == "" {
		return nil, t.abandon(ctx, &Error{Kind: KindCapability, Op: "capabilities",
			Msg: fmt.Sprintf("writes need :candidate and :confirmed-commit; the switch advertised candidate=%v, confirmed-commit=%q.", info.Candidate, info.ConfirmedCommit)})
	}

	// Locks held by others, as listed in netconf-state. A lock with no named
	// holder (a partial lock) counts too.
	if info.CandidateLocked && info.CandidateLockedBy != own {
		return nil, t.abandon(ctx, lockedBy("candidate", info.CandidateLockedBy))
	}
	if t.c.settings.LockRunning && info.RunningLocked && info.RunningLockedBy != own {
		return nil, t.abandon(ctx, lockedBy("running", info.RunningLockedBy))
	}

	// "discard" never discards while another NETCONF session is open
	// (possible with on_other_sessions = "warn"):
	// the shared candidate may hold that session's work in progress. Not
	// discarding is no way out either: <commit> commits the WHOLE candidate,
	// so that work could go into running with our edit. Even taking the lock
	// and releasing it could discard it (RFC 6241 section 8.3.5.2). So stop here,
	// before locking anything.
	if t.c.settings.Leftover == LeftoverDiscard && len(info.OtherSessions) > 0 {
		return nil, t.abandon(ctx, &Error{Kind: KindLeftover, Op: "leftover check",
			Msg: fmt.Sprintf("NETCONF session(s) %v are open besides ours. leftover_candidate_changes = \"discard\" would discard the shared candidate datastore, "+
				"which may hold that session's work in progress, and the provider never does that while another session is open. "+
				"Without discarding, the commit could carry that work into running together with this change. Nothing was locked or changed. "+
				"Wait until the other session has ended (check on the switch CLI), then run Terraform again.", sessionIDs(info.OtherSessions))})
	}

	// "stop" looks for leftovers BEFORE taking the lock: releasing a candidate
	// lock discards every outstanding change (RFC 6241 section 8.3.5.2), so
	// finding someone's leftovers only after locking would destroy them on
	// the way out. (A switch that follows RFC 6241 section 7.5 refuses the
	// lock anyway while the candidate is dirty; whether FSOS does is not
	// known.)
	if t.c.settings.Leftover == LeftoverStop {
		if err := t.stopIfLeftovers(ctx); err != nil {
			return nil, err
		}
	}

	if err := t.lockCandidate(ctx); err != nil {
		return nil, err
	}
	if t.c.settings.LockRunning {
		if err := t.s.okRPC(ctx, "lock", "running", rpc.Lock{Target: rpc.Running}); err != nil {
			if _, h, found := lockHolder(err); found && h != 0 && h != own {
				err = lockedBy("running", h)
			}
			return nil, t.abandon(ctx, err)
		}
		t.lockedRunning = true
	}
	t.timed("lock")

	// The state before the change, and leftover candidate changes on the
	// objects being changed (again, now that we hold the lock).
	before, rawBefore, rawCand, err := t.readBoth(ctx)
	if err != nil {
		return nil, t.abandon(ctx, err)
	}
	t.rawBefore = rawBefore
	same, err := fsmodel.EquivalentUnordered(rawBefore, rawCand)
	if err != nil {
		return nil, t.abandon(ctx, &Error{Kind: KindProtocol, Op: "compare", Msg: "could not compare candidate with running.", Err: err})
	}
	if !same {
		t.res.LeftoversOnTouchedObjects = true
		if t.c.settings.Leftover == LeftoverStop {
			return nil, t.abandon(ctx, leftoverError(rawBefore, rawCand, true))
		}
		t.warn(ctx, "The candidate held uncommitted changes to the objects being changed; they were discarded (leftover_candidate_changes = \"discard\"). "+
			leftoverDetail(rawBefore, rawCand))
	}
	t.timed("compare")

	// Always discard leftovers while holding the lock, so the commit carries
	// only this change. <commit> commits the
	// WHOLE candidate, and leftovers on other objects cannot be seen without
	// an unfiltered read.
	if t.c.settings.Leftover == LeftoverDiscard {
		if err := t.s.okRPC(ctx, "discard-changes", "", rpc.DiscardChanges{}); err != nil {
			return nil, t.abandon(ctx, err)
		}
		t.timed("discard")
	}

	if t.ch.Precondition != nil {
		if err := t.ch.Precondition(before); err != nil {
			return nil, t.abandon(ctx, &Error{Kind: KindPrecondition, Op: "precondition", Msg: err.Error(), Err: err})
		}
	}

	edit := rpc.EditConfig{Target: rpc.Candidate, Config: t.ch.Edit}
	if info.RollbackOnError {
		edit.ErrorOption = rpc.RollbackOnError
	}
	t.edited = true
	if err := t.s.okRPC(ctx, "edit-config", "candidate", edit); err != nil {
		return nil, t.abandon(ctx, err)
	}
	t.timed("edit")

	if info.Validate && !t.c.settings.SkipValidate {
		if err := t.s.okRPC(ctx, "validate", "candidate", rpc.Validate{Source: rpc.Candidate}); err != nil {
			return nil, t.abandon(ctx, err)
		}
		t.timed("validate")
	}

	confirmTimeout := t.c.settings.ConfirmTimeout
	if t.c.settings.TestSkipConfirm == SkipConfirmWait {
		confirmTimeout = t.c.waitTimeout()
	}
	t.committed = committedUnknown
	// nemith never sends a request whose context is already done (v0.0.4:
	// its send loop checks the context before writing), so a cancellation
	// that came before this point means the commit was not sent.
	notSent := ctx.Err() != nil
	commitSentAt := time.Now()
	if err := t.s.okRPC(ctx, "commit", "", rpc.Commit{Confirmed: true, ConfirmTimeout: int64(confirmTimeout / time.Second)}); err != nil {
		if IsKind(err, KindRPC) || IsKind(err, KindGuard) || notSent {
			// The switch refused the commit (a commit is all-or-nothing,
			// RFC 6241 section 8.3.4.1), or it was never sent: running is
			// unchanged.
			t.committed = committedNo
		}
		return nil, t.abandon(ctx, err)
	}
	t.committed = committedPending
	t.timed("confirmed_commit")

	switch t.c.settings.TestSkipConfirm {
	case SkipConfirmDrop:
		return nil, t.skipDrop(ctx, rawBefore, confirmTimeout)
	case SkipConfirmWait:
		return nil, t.skipWait(ctx, rawBefore, confirmTimeout)
	}

	after, _, err := t.s.getConfig(ctx, Running, t.ch.Filter)
	if err != nil {
		if t.s.broken {
			return nil, t.abandon(ctx, err)
		}
		// The session still works but we cannot verify: revert. Say that
		// the read failed, not that it mismatched.
		return nil, t.revert(ctx, rawBefore, &Error{Kind: KindVerify, Op: "read-back",
			Msg: "could not read back running after the confirmed commit, so the change could not be verified and was not confirmed: " + err.Error(), Err: err})
	}
	t.timed("readback")
	if verr := t.ch.Verify(after); verr != nil {
		return nil, t.revert(ctx, rawBefore, &Error{Kind: KindVerify, Op: "verify",
			Msg: "the read-back after the confirmed commit did not match the intended state: " + verr.Error(), Err: verr})
	}

	// Confirm only with a safe margin left in the confirm window. A confirming
	// <commit/> that arrives after the switch has already reverted at the
	// timeout would commit whatever the candidate still holds, and RFC 6241
	// does not say what the candidate holds after such a revert: possibly our
	// edit, now with no safety net.
	if left, ok := confirmWindowLeft(commitSentAt, confirmTimeout, time.Now()); !ok {
		return nil, t.revert(ctx, rawBefore, &Error{Kind: KindVerify, Op: "confirm window",
			Msg: fmt.Sprintf("only %s of the %s confirm-timeout was left after the read-back, less than the safety margin of %s, so the change was not confirmed "+
				"(a late confirming commit could commit it after the switch had already reverted, without a safety net). "+
				"Raise confirm_timeout_seconds, or find out why the read-back was slow.", left.Round(time.Second), confirmTimeout, confirmMargin(confirmTimeout))})
	}

	notSent = ctx.Err() != nil // see the confirmed commit above
	if err := t.s.okRPC(ctx, "commit", "", rpc.Commit{}); err != nil {
		e := asError(err)
		// A cancellation before sending, an rpc-error, or a refusal by the
		// wire guard means the switch did not apply the confirming commit.
		// Anything else (a timeout, a cancellation while it was pending, a
		// dropped connection) means the request may have reached the switch
		// and been applied, and only its reply was lost: then nobody can
		// tell from here whether the change is confirmed.
		refused := e.Kind == KindRPC || e.Kind == KindGuard
		if !t.s.broken {
			// End the session now: an unconfirmed commit reverts.
			t.s.close(ctx)
		}
		switch {
		case notSent:
			t.committed = committedPendingLost
			e.Revert = "The operation was cancelled before the confirming <commit> was sent, so the change was never confirmed; the session was ended and the switch must revert (RFC 6241 §8.4.1). " +
				"Run `terraform plan` to check (if the session had to be dropped, wait until it is gone from the switch first)."
		case refused:
			t.committed = committedEndedUnconfirmed
			e.Revert = "The confirming <commit> failed, so the change was never confirmed; the session was closed and the switch must revert (RFC 6241 §8.4.1). Run `terraform plan` to check."
		default:
			t.committed = committedConfirmUnknown
			e.Revert = "No usable reply to the confirming <commit>: the change may or may not be confirmed. Once the old session is gone from the switch, " +
				"run `terraform plan`: no diff means the change is in place; a diff means the switch reverted it."
		}
		return nil, t.wrap(e)
	}
	t.committed = committedConfirmed
	t.timed("confirm")

	if t.c.settings.SaveToStartup {
		t.save(ctx)
	}

	// Committed. Unlock and close; failures here are only warnings.
	t.unlockAll(ctx)
	if err := t.s.close(ctx); err != nil {
		t.warn(ctx, "close-session failed after a successful commit: "+err.Error())
	}
	t.timed("close")
	t.res.Before, t.res.After = before, after
	return t.res, nil
}

// readBoth reads the change's objects from running and from the candidate.
func (t *txn) readBoth(ctx context.Context) (*fsmodel.Data, []byte, []byte, error) {
	before, rawBefore, err := t.s.getConfig(ctx, Running, t.ch.Filter)
	if err != nil {
		return nil, nil, nil, err
	}
	_, rawCand, err := t.s.getConfig(ctx, Candidate, t.ch.Filter)
	if err != nil {
		return nil, nil, nil, err
	}
	return before, rawBefore, rawCand, nil
}

// stopIfLeftovers is the "stop" policy's check before the lock is taken.
func (t *txn) stopIfLeftovers(ctx context.Context) error {
	_, rawRun, rawCand, err := t.readBoth(ctx)
	if err != nil {
		return t.abandon(ctx, err)
	}
	same, err := fsmodel.EquivalentUnordered(rawRun, rawCand)
	if err != nil {
		return t.abandon(ctx, &Error{Kind: KindProtocol, Op: "compare", Msg: "could not compare candidate with running.", Err: err})
	}
	if !same {
		t.res.LeftoversOnTouchedObjects = true
		return t.abandon(ctx, leftoverError(rawRun, rawCand, false))
	}
	return nil
}

func leftoverDetail(rawRunning, rawCandidate []byte) string {
	return fmt.Sprintf("running: %s | candidate: %s", canonicalSnippet(rawRunning), canonicalSnippet(rawCandidate))
}

func leftoverError(rawRunning, rawCandidate []byte, locked bool) *Error {
	when := "before taking the lock, so nothing was locked or discarded"
	if locked {
		when = "after taking the lock"
	}
	return &Error{Kind: KindLeftover, Op: "compare",
		Msg: "the shared candidate datastore holds uncommitted changes to the objects this change touches, probably left by another session (found " +
			when + "). leftover_candidate_changes = \"stop\": nothing was changed. Find out who made them before discarding them " +
			"(or set leftover_candidate_changes = \"discard\"). " + leftoverDetail(rawRunning, rawCandidate)}
}

// lockCandidate takes the candidate lock. A lock-denied with no holder is
// what RFC 6241 section 7.5 prescribes while the candidate has uncommitted
// changes (whether FSOS does this is not known); with
// leftover_candidate_changes =
// "discard" and no other session open, those changes are discarded and the
// lock is tried exactly once more.
func (t *txn) lockCandidate(ctx context.Context) error {
	own := t.s.info.SessionID
	err := t.s.okRPC(ctx, "lock", "candidate", rpc.Lock{Target: rpc.Candidate})
	if err == nil {
		t.lockedCandidate = true
		return nil
	}
	if !IsKind(err, KindRPC) {
		return t.abandon(ctx, err)
	}
	tag, holder, found := lockHolder(err)
	if found && holder != 0 && holder != own {
		return t.abandon(ctx, lockedBy("candidate", holder))
	}
	if tag != "lock-denied" && tag != "in-use" {
		return t.abandon(ctx, err)
	}
	explain := "The candidate lock was refused without naming another session. RFC 6241 §7.5 refuses the lock while the candidate holds " +
		"uncommitted changes (not yet established for FSOS)."
	if t.c.settings.Leftover != LeftoverDiscard {
		return t.abandon(ctx, &Error{Kind: KindLeftover, Op: "lock", Msg: explain +
			" leftover_candidate_changes = \"stop\": nothing was changed. Find out who left changes in the candidate.", Err: err})
	}
	if len(t.s.info.OtherSessions) > 0 {
		return t.abandon(ctx, &Error{Kind: KindLeftover, Op: "lock", Msg: explain +
			" Another NETCONF session is open, so the provider will not discard changes it does not hold the lock for: they may be that session's work in progress.", Err: err})
	}
	// This is the only discard made WITHOUT holding the lock, and it is made
	// only when no other session is open and nobody holds a lock: their work
	// in progress could be in the candidate. Check again right before it,
	// not just at session open.
	data, stateErr := t.s.get(ctx, fsmodel.FilterNetconfState())
	if stateErr != nil {
		return t.abandon(ctx, stateErr)
	}
	if others, locked := othersAndCandidateLock(data, own); others > 0 || locked {
		return t.abandon(ctx, &Error{Kind: KindLeftover, Op: "lock", Msg: explain + fmt.Sprintf(
			" Just before discarding, netconf-state showed %d other session(s) (candidate locked: %v), so nothing was discarded or changed.", others, locked), Err: err})
	}
	t.warn(ctx, explain+" No other session is open and leftover_candidate_changes = \"discard\": discarding them and trying the lock once more.")
	if err := t.s.okRPC(ctx, "discard-changes", "", rpc.DiscardChanges{}); err != nil {
		return t.abandon(ctx, err)
	}
	if err := t.s.okRPC(ctx, "lock", "candidate", rpc.Lock{Target: rpc.Candidate}); err != nil {
		if IsKind(err, KindRPC) {
			err = &Error{Kind: KindLeftover, Op: "lock", Msg: "the candidate lock was refused again after discarding; giving up (no further retries).", Err: err}
		}
		return t.abandon(ctx, err)
	}
	t.lockedCandidate = true
	return nil
}

// abandon cleans up before (or instead of) a commit: discard our edit if we
// may have made one (only while holding the lock, so only our edit), unlock,
// close. It returns cause wrapped with the change and commit status.
func (t *txn) abandon(ctx context.Context, cause error) error {
	e := asError(cause)
	ctx, cancel := cleanupContext(ctx) // clean up even after Ctrl-C between RPCs
	defer cancel()
	var notes []string
	if !t.s.broken && !t.s.closed && e.Kind == KindRPC && e.Op == "edit-config" && t.lockedCandidate && t.rawBefore != nil {
		notes = append(notes, t.candidateAfterRefusal(ctx)) // may break the session (timeout): handled below
	}
	if !t.s.broken && !t.s.closed && e.Kind == KindRPC && e.Op == "commit" && t.committed == committedNo && t.rawBefore != nil {
		notes = append(notes, t.runningAfterRefusedCommit(ctx)) // may break the session too
	}
	if !t.s.broken && !t.s.closed {
		if t.edited && t.lockedCandidate {
			if err := t.s.okRPC(ctx, "discard-changes", "", rpc.DiscardChanges{}); err != nil {
				notes = append(notes, "discarding our edit failed: "+err.Error())
			} else {
				notes = append(notes, "our edit was discarded from the candidate")
			}
		}
		t.unlockAll(ctx)
		t.s.close(ctx)
	} else {
		if t.committed == committedPending {
			// The session was lost while our confirmed commit waited for
			// its confirming commit.
			t.committed = committedPendingLost
			notes = append(notes, "the connection was dropped before the confirming commit, so the switch must revert the confirmed commit because the session ended "+
				"(RFC 6241 §8.4.1), at the latest when the confirm-timeout expires; once the old session is gone, run `terraform plan` to check")
		}
		if t.edited {
			notes = append(notes, "the connection was dropped; the switch releases the lock and discards the locked candidate's changes when the session ends (RFC 6241 §8.3.5.2)")
		}
	}
	if len(notes) > 0 {
		e.Msg = strings.TrimSpace(e.Msg + " (" + strings.Join(notes, "; ") + ")")
	}
	return t.wrap(e)
}

// candidateAfterRefusal reads the change's objects from the candidate after
// the switch refused our <edit-config>, before it is discarded, and says
// whether the refused edit left anything behind. With rollback-on-error the
// switch must leave the candidate untouched. Running is not affected either
// way: nothing was committed.
func (t *txn) candidateAfterRefusal(ctx context.Context) string {
	how := "with rollback-on-error"
	if !t.s.info.RollbackOnError {
		how = "without rollback-on-error (not advertised)"
	}
	_, raw, err := t.s.getConfig(ctx, Candidate, t.ch.Filter)
	if err != nil {
		return "could not read the candidate after the refused edit (" + err.Error() + ")"
	}
	same, err := fsmodel.EquivalentUnordered(t.rawBefore, raw)
	switch {
	case err != nil:
		return "could not compare the candidate after the refused edit (" + err.Error() + ")"
	case same:
		return "the edit was sent " + how + ", and the switch left the candidate unchanged; running was never touched"
	default:
		return "WARNING: the edit was sent " + how + ", yet the switch left PART of it in the candidate: " + canonicalSnippet(raw) +
			" (before: " + canonicalSnippet(t.rawBefore) + "). It is discarded next; running was never touched"
	}
}

// runningAfterRefusedCommit reads the change's objects from running after
// the switch refused our <commit>, and sets t.committed from what it finds.
// A refused commit changes nothing (RFC 6241 section 8.3.4.1), and FSOS
// behaves so; this checks it every time instead of assuming it.
func (t *txn) runningAfterRefusedCommit(ctx context.Context) string {
	_, raw, err := t.s.getConfig(ctx, Running, t.ch.Filter)
	if err != nil {
		t.committed = committedRefusedUnread
		return "could not read running after the refused commit (" + err.Error() + ")"
	}
	same, err := fsmodel.EquivalentUnordered(t.rawBefore, raw)
	switch {
	case err != nil:
		t.committed = committedRefusedUnread
		return "could not compare running after the refused commit (" + err.Error() + ")"
	case same:
		t.committed = committedNoChecked
		return "running read back unchanged"
	default:
		t.committed = committedRefusedChanged
		return "WARNING: the switch refused the commit, yet running changed: " + canonicalSnippet(raw) + " (before: " + canonicalSnippet(t.rawBefore) + ")"
	}
}

// unlockAll releases our locks in reverse order. Failures are warnings: the
// session ends right after, which releases them too.
func (t *txn) unlockAll(ctx context.Context) {
	if t.lockedRunning && !t.s.broken {
		if err := t.s.okRPC(ctx, "unlock", "running", rpc.Unlock{Target: rpc.Running}); err != nil {
			t.warn(ctx, "unlock running failed: "+err.Error())
		}
		t.lockedRunning = false
	}
	if t.lockedCandidate && !t.s.broken {
		if err := t.s.okRPC(ctx, "unlock", "candidate", rpc.Unlock{Target: rpc.Candidate}); err != nil {
			t.warn(ctx, "unlock candidate failed: "+err.Error())
		}
		t.lockedCandidate = false
	}
}

// revert undoes a pending confirmed commit after a failed verification
// (or a failed read-back); e says which.
func (t *txn) revert(ctx context.Context, rawBefore []byte, e *Error) error {
	if t.s.info.ConfirmedCommit == "1.1" && !t.s.broken {
		if err := t.s.okRPC(ctx, "cancel-commit", "", rpc.CancelCommit{}); err == nil {
			t.committed = "confirmed commit cancelled with <cancel-commit/>"
			e.Revert = "<cancel-commit/> sent (confirmed-commit 1.1). " + t.describeRevert(ctx, t.s, rawBefore)
			// Our edit may still be in the candidate; we hold the lock.
			t.edited = true
			if !t.s.broken {
				if err := t.s.okRPC(ctx, "discard-changes", "", rpc.DiscardChanges{}); err != nil {
					t.warn(ctx, "discard-changes after cancel-commit failed: "+err.Error())
				}
				t.unlockAll(ctx)
				t.s.close(ctx)
			}
			return t.wrap(e)
		} else {
			e.Revert = "<cancel-commit/> failed (" + err.Error() + "); falling back to ending the session. "
		}
	}

	// confirmed-commit 1.0 (or cancel-commit failed): end the session; the
	// switch must revert (RFC 6241 section 8.4.1). Then confirm in a fresh session,
	// but only if the old one ended cleanly.
	oldID := t.s.info.SessionID
	cleanly := t.endSession(ctx)
	t.committed = committedEndedUnconfirmed
	if !cleanly {
		t.committed = committedPendingLost
	}
	e.Revert += "The session was ended without the confirming commit, so the switch must revert (RFC 6241 §8.4.1). " +
		t.checkRevertFresh(ctx, cleanly, rawBefore, oldID)
	return t.wrap(e)
}

// endSession ends the session with <close-session> and reports whether it
// ended cleanly (the switch answered <ok/>). It returns false, and sends
// nothing, if the session was already dropped.
func (t *txn) endSession(ctx context.Context) bool {
	if t.s.broken || t.s.closed {
		return false
	}
	return t.s.close(ctx) == nil
}

// checkRevertFresh confirms a revert by reading in a NEW session, but only
// after the old session ended cleanly with <close-session>. After a timeout
// or a dropped connection the old session may still be stuck on the switch:
// opening another one then would be an automatic reconnect, which the
// provider never makes, and with max-sessions 1 it would be refused or pile
// up anyway. Even
// after a clean close it first waits RevertSettleWait: FSOS acknowledges
// <close-session> before the session (and its revert) has ended.
func (t *txn) checkRevertFresh(ctx context.Context, closedCleanly bool, rawBefore []byte, oldID uint64) string {
	if !closedCleanly {
		return "The old session did not end cleanly (no <ok/> to <close-session>), so no new session was opened to check the revert " +
			"(it could be refused, or pile up behind the old one). Once the old session is gone from the switch, run `terraform plan` to check."
	}
	wait := t.c.revertSettleWait()
	t.c.log.Warn(ctx, "fsnetconf waiting for the switch to end the session before checking the revert",
		map[string]any{"session_id": oldID, "seconds": wait.Seconds()})
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return "Cancelled while waiting to check the revert; nothing more was sent. Run `terraform plan` to check."
	}
	return t.c.confirmRevertFresh(ctx, t.ch.Filter, rawBefore, oldID, wait)
}

// skipDrop is test_skip_confirm = "drop": the switch must revert when the
// session ends.
func (t *txn) skipDrop(ctx context.Context, rawBefore []byte, timeout time.Duration) error {
	oldID := t.s.info.SessionID
	cleanly := t.endSession(ctx)
	t.committed = committedEndedUnconfirmed
	if !cleanly {
		t.committed = committedPendingLost
	}
	return t.wrap(&Error{Kind: KindSkipConfirm, Op: "test_skip_confirm=drop",
		Msg: fmt.Sprintf("test_skip_confirm = \"drop\": the confirmed commit (confirm-timeout %s) was sent and the session was closed WITHOUT the confirming commit. "+
			"The switch must revert because the session ended (RFC 6241 §8.4.1). Run `terraform plan`: it must show this change again.", timeout),
		Revert: t.checkRevertFresh(ctx, cleanly, rawBefore, oldID)})
}

// skipWait is test_skip_confirm = "wait", a revert at the confirm-timeout:
// stay connected and idle (SSH keepalives only) for the
// confirm-timeout plus a margin, then read back in the same session.
func (t *txn) skipWait(ctx context.Context, rawBefore []byte, timeout time.Duration) error {
	wait := timeout + t.c.waitExtra()
	t.c.log.Warn(ctx, "fsnetconf test_skip_confirm=wait: idling", map[string]any{"session_id": t.s.info.SessionID, "seconds": wait.Seconds()})
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.s.abort(ctx, "cancelled during test_skip_confirm=wait")
		return t.wrap(&Error{Kind: KindCanceled, Op: "test_skip_confirm=wait", SessionMayBeStuck: true,
			Msg: "cancelled while waiting; the connection was dropped, so the switch must revert because the session ended.", Err: ctx.Err()})
	}
	desc := t.describeRevert(ctx, t.s, rawBefore)
	// Whatever happened, our edit may still be in the candidate; we hold the
	// lock.
	if !t.s.broken {
		if err := t.s.okRPC(ctx, "discard-changes", "", rpc.DiscardChanges{}); err != nil {
			t.warn(ctx, "discard-changes after the wait failed: "+err.Error())
		}
		t.unlockAll(ctx)
		t.s.close(ctx)
	}
	return t.wrap(&Error{Kind: KindSkipConfirm, Op: "test_skip_confirm=wait",
		Msg:    fmt.Sprintf("test_skip_confirm = \"wait\": the confirmed commit (confirm-timeout %s) was never confirmed; the session stayed open and idle for %s.", timeout, wait),
		Revert: "Read back in the same session after the wait: " + desc})
}

// describeRevert reads the change's objects from running in s and says
// whether they are back to the state before the change.
func (t *txn) describeRevert(ctx context.Context, s *session, rawBefore []byte) string {
	if s.broken || s.closed {
		return "Could not read back (the session is gone); run `terraform plan` to check."
	}
	_, raw, err := s.getConfig(ctx, Running, t.ch.Filter)
	if err != nil {
		return "Could not read back (" + err.Error() + "); run `terraform plan` to check."
	}
	return revertVerdict(rawBefore, raw)
}

// confirmRevertFresh opens a new session (the client's mutex is still held)
// and reads the change's objects from running. oldID is the session that
// left the commit unconfirmed; waited is how long ago its close was answered.
func (c *Client) confirmRevertFresh(ctx context.Context, filter string, rawBefore []byte, oldID uint64, waited time.Duration) string {
	s, err := c.openSession(ctx, false)
	if err != nil {
		return fmt.Sprintf("Could not open a new session %s after closing session %d to confirm the revert (%v). Run `terraform plan` to check. "+
			"If the new session was refused, the switch had not freed the old session's slot yet.", waited, oldID, err)
	}
	defer s.close(ctx)
	old := fmt.Sprintf("the switch no longer lists session %d", oldID)
	for _, o := range s.info.OtherSessions {
		if o.ID == oldID {
			old = fmt.Sprintf("the switch STILL lists session %d (it has not finished ending it, so it may not have reverted yet)", oldID)
		}
	}
	_, raw, err := s.getConfig(ctx, Running, filter)
	if err != nil {
		return fmt.Sprintf("Read-back in a new session %s after the close failed (%v); %s. Run `terraform plan` to check.", waited, err, old)
	}
	return fmt.Sprintf("Read-back in a new session %s after the switch answered <close-session>: %s; %s", waited, old, revertVerdict(rawBefore, raw))
}

func revertVerdict(rawBefore, rawNow []byte) string {
	same, err := fsmodel.EquivalentUnordered(rawBefore, rawNow)
	switch {
	case err != nil:
		return "could not compare the read-back with the state before the change (" + err.Error() + ")."
	case same:
		return "running is back to the state before the change (reverted)."
	default:
		return "WARNING: running does NOT match the state before the change: " + canonicalSnippet(rawNow) +
			" (before: " + canonicalSnippet(rawBefore) + "). Stop and check the switch."
	}
}

// canonicalSnippet renders XML compactly for an error message.
func canonicalSnippet(b []byte) string {
	s, err := fsmodel.CanonicalUnordered(b)
	if err != nil {
		s = string(b)
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	if s == "" {
		s = "(empty)"
	}
	return s
}

func lockedBy(ds string, holder uint64) *Error {
	who := fmt.Sprintf("NETCONF session %d", holder)
	if holder == 0 {
		who = "a session netconf-state does not name (a partial lock, or a non-NETCONF holder)"
	}
	return &Error{Kind: KindLocked, Op: "lock",
		Msg: fmt.Sprintf("the %s datastore is locked by %s. The provider never breaks locks (no <kill-session>). "+
			"Wait for that session (your other automation?) to finish, then run Terraform again.", ds, who)}
}

// asError returns err as a fresh *Error value (a copy, so callers can add
// fields without changing an error someone else holds).
func asError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		c := *e
		return &c
	}
	return &Error{Kind: KindProtocol, Msg: err.Error(), Err: err}
}

// wrap stamps an error with the change summary and commit status, and adds
// the warnings collected so far. On failure the error is all Terraform shows,
// and some warnings describe destructive steps already taken (leftover
// candidate changes discarded) or clean-up that failed.
func (t *txn) wrap(err error) error {
	e := asError(err)
	if e.Change == "" {
		e.Change = t.ch.Summary
	}
	if e.Committed == "" {
		e.Committed = t.committed
	}
	if e.SessionID == 0 {
		e.SessionID = t.s.info.SessionID
	}
	if len(t.res.Warnings) > 0 {
		e.Msg = strings.TrimSpace(e.Msg) + " Warnings: " + strings.Join(t.res.Warnings, " | ")
	}
	return e
}

// withChange stamps an error from before the transaction started.
func withChange(err error, summary, committed string) error {
	e := asError(err)
	if e.Change == "" {
		e.Change = summary
	}
	if e.Committed == "" {
		e.Committed = committed
	}
	return e
}

// confirmMargin is how much of the confirm window must be left before the
// confirming commit is sent: a quarter of it, and at least 10 s.
func confirmMargin(timeout time.Duration) time.Duration {
	if m := timeout / 4; m > 10*time.Second {
		return m
	}
	return 10 * time.Second
}

// confirmWindowLeft returns how much of the confirm window is left at now,
// counted (conservatively) from just before the confirmed commit was sent,
// and whether that is at least confirmMargin.
func confirmWindowLeft(sentAt time.Time, timeout time.Duration, now time.Time) (time.Duration, bool) {
	left := sentAt.Add(timeout).Sub(now)
	return left, left >= confirmMargin(timeout)
}

// othersAndCandidateLock counts sessions other than own in a netconf-state
// reply, and says whether the candidate is locked.
func othersAndCandidateLock(d *fsmodel.Data, own uint64) (int, bool) {
	if d == nil || d.NetconfState == nil {
		return 1, true // unknown: assume the worst
	}
	others := 0
	for _, s := range d.NetconfState.Sessions {
		if s.ID != own {
			others++
		}
	}
	locked := false
	for _, ds := range d.NetconfState.Datastores {
		if ds.Name == "candidate" && ds.Lock != nil {
			locked = true
		}
	}
	return others, locked
}
