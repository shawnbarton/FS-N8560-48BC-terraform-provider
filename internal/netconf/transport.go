package netconf

import (
	"bytes"
	"io"
	"sync"

	"nemith.io/netconf/transport"
)

// guardedTransport wraps the real NETCONF-over-SSH transport. Every
// outgoing message is buffered, checked by the wire guard, logged, and only
// then written to the real transport. Every incoming message is logged.
//
// nemith's Session uses one writer and one reader at a time, so the guard
// state needs no lock; the mutex only protects against misuse.
type guardedTransport struct {
	inner transport.Transport
	guard *wireGuard
	// onSend and onRecv receive each complete message (for logging). They
	// may be nil.
	onSend func(msg []byte)
	onRecv func(msg []byte)

	// mu serialises the guard, writes to the real transport, and Close.
	// nemith closes the transport from two goroutines when the switch ends
	// the connection first (its receive loop on EOF, and Session.Close), and
	// x/crypto's channel CloseWrite is not synchronised with a concurrent
	// write; doing both under one mutex, and closing only once, avoids that
	// data race.
	mu        sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

var _ transport.Transport = (*guardedTransport)(nil)

// MsgWriter returns a writer that buffers one whole message. Nothing reaches
// the switch until Close, and only if the guard accepts the message.
func (t *guardedTransport) MsgWriter() (io.WriteCloser, error) {
	return &guardedWriter{t: t}, nil
}

// MsgReader passes through to the real transport, copying what is read so
// it can be logged when the message is closed.
func (t *guardedTransport) MsgReader() (io.ReadCloser, error) {
	r, err := t.inner.MsgReader()
	if err != nil {
		return nil, err
	}
	if t.onRecv == nil {
		return r, nil
	}
	return &loggingReader{r: r, onClose: t.onRecv}, nil
}

// Close closes the real transport (the SSH channel), once.
func (t *guardedTransport) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.closeErr = t.inner.Close()
	})
	return t.closeErr
}

// Upgrade switches the real transport to chunked framing (RFC 6242, section
// 4.2).
// nemith calls it after the hello exchange when both sides offer base:1.1;
// without this pass-through the wrapper would hide the inner transport's
// Upgrade method and framing would silently stay end-of-message.
func (t *guardedTransport) Upgrade() {
	if u, ok := t.inner.(interface{ Upgrade() }); ok {
		u.Upgrade()
	}
}

type guardedWriter struct {
	t      *guardedTransport
	buf    bytes.Buffer
	closed bool
	// failed is the first Write error. A message whose writing failed is
	// incomplete (the caller meant to send more), so Close sends nothing.
	failed error
}

func (w *guardedWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, transport.ErrInvalidIO
	}
	if w.failed != nil {
		return 0, w.failed
	}
	if w.buf.Len()+len(p) > maxOutgoingMessage {
		w.failed = errGuard("message exceeds %d bytes", maxOutgoingMessage)
		return 0, w.failed
	}
	return w.buf.Write(p)
}

// Close checks the complete message and, if allowed, sends it.
func (w *guardedWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.failed != nil {
		return w.failed
	}
	msg := w.buf.Bytes()

	w.t.mu.Lock()
	defer w.t.mu.Unlock()
	if err := w.t.guard.check(msg); err != nil {
		return err
	}
	if w.t.onSend != nil {
		w.t.onSend(msg)
	}

	iw, err := w.t.inner.MsgWriter()
	if err != nil {
		return err
	}
	if _, err := iw.Write(msg); err != nil {
		_ = iw.Close()
		return err
	}
	return iw.Close()
}

type loggingReader struct {
	r       io.ReadCloser
	buf     bytes.Buffer
	onClose func([]byte)
	once    sync.Once
}

// maxLoggedReply bounds how much of a reply is kept for the debug log.
const maxLoggedReply = 64 * 1024

func (l *loggingReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if n > 0 && l.buf.Len() < maxLoggedReply {
		room := maxLoggedReply - l.buf.Len()
		if room > n {
			room = n
		}
		l.buf.Write(p[:room])
	}
	return n, err
}

func (l *loggingReader) Close() error {
	err := l.r.Close()
	l.once.Do(func() { l.onClose(l.buf.Bytes()) })
	return err
}
