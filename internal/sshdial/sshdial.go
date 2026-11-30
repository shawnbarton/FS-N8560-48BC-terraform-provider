// Package sshdial opens the SSH connection to the switch, optionally through
// a jump host, with strict host-key checking.
//
// How it works (no ProxyCommand, so it behaves the same on Windows and Linux):
//
//  1. ssh.Dial to the jump host (public-key login), if one is configured.
//  2. jumpClient.Dial("tcp", "switch:830"): the jump host opens a TCP stream
//     to the switch (an SSH "direct-tcpip" channel).
//  3. ssh.NewClientConn over that stream, then ssh.NewClient: an SSH
//     connection to the switch, password login only.
//
// Host keys are checked against known_hosts with
// golang.org/x/crypto/ssh/knownhosts (hashed entries work). There is no
// option to skip the check: InsecureIgnoreHostKey is never used.
//
// The switch signs its host key only with "ssh-rsa" (RSA with SHA-1), which
// x/crypto lists as insecure. It is therefore offered
// explicitly, last, for the switch connection only.
package sshdial

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Sentinel errors for classification by callers (errors.Is). The returned
// errors carry a full explanation; these only identify the class.
var (
	// ErrUnknownHostKey: known_hosts has no entry for the host. The message
	// says which host:port was looked up (e.g. "[192.0.2.10]:830") and how
	// to add the key.
	ErrUnknownHostKey = errors.New("host key not in known_hosts")
	// ErrHostKeyMismatch: known_hosts has a DIFFERENT key for the host. The
	// message says so loudly; this is what an attack looks like.
	ErrHostKeyMismatch = errors.New("host key does not match known_hosts")
	// ErrAuth: the server rejected our credentials. For the switch the
	// message reminds that FSOS allows a limited number of attempts
	// (ip ssh authentication-retries, default 3).
	ErrAuth = errors.New("authentication failed")
	// ErrJump: anything that failed on the jump-host leg (dial, handshake,
	// auth, or the jump host refusing to open the TCP stream to the switch).
	// Wraps the more specific error where there is one.
	ErrJump = errors.New("jump host")
	// ErrTimeout: the connect timeout expired.
	ErrTimeout = errors.New("ssh connect timeout")
)

// SwitchHostKeyAlgorithms is the explicit host-key algorithm list offered to
// the switch, in preference order: rsa-sha2-512, rsa-sha2-256, ssh-rsa.
// x/crypto must implement every entry: an x/crypto without ssh-rsa cannot
// reach the switch.
func SwitchHostKeyAlgorithms() []string {
	return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
}

// Config is everything needed to reach the switch.
type Config struct {
	// Host and Port of the switch's NETCONF SSH server, e.g. 192.0.2.10:830.
	// Through a jump host, Host is resolved BY THE JUMP HOST.
	Host string
	Port int
	// User and Password for the switch. Password login only: no keys, no
	// agent, so none of the switch's few login attempts are wasted. If the
	// switch offers keyboard-interactive instead of password, the same
	// password answers its prompts.
	User     string
	Password string
	// KnownHostsFile holds the host keys of the switch and the jump host.
	// "~" is expanded. Required.
	KnownHostsFile string
	// ConnectTimeout bounds each leg's TCP connect plus SSH handshake and
	// login. Zero means DefaultConnectTimeout.
	ConnectTimeout time.Duration
	// Jump is nil for a direct connection.
	Jump *JumpConfig
	// Logf, if set, receives one-line debug messages (which leg is being
	// dialled, which auth method the server asked for, negotiated host-key
	// algorithm). Never passwords or key material.
	Logf func(format string, args ...any)
}

// JumpConfig describes the SSH jump host (bastion).
type JumpConfig struct {
	Host string
	Port int // zero means 22
	User string
	// PrivateKeyFile is an OpenSSH or PEM private key; "~" is expanded.
	// On Windows this is typically C:\Users\<user>\.ssh\id_rsa.
	PrivateKeyFile string
	// PrivateKeyPassphrase decrypts the key if it is encrypted. The provider
	// reads it from the environment variable FSNETCONF_JUMP_KEY_PASSPHRASE.
	// An encrypted key without a passphrase is an error that says so.
	PrivateKeyPassphrase string
}

// DefaultConnectTimeout applies when Config.ConnectTimeout is zero.
const DefaultConnectTimeout = 15 * time.Second

// passphraseEnvVar is only named in error messages; the provider reads it.
const passphraseEnvVar = "FSNETCONF_JUMP_KEY_PASSPHRASE"

// keepaliveRequest is the global request OpenSSH itself uses as a keepalive.
// Servers that do not know it answer "failure", which still proves the
// connection is alive: only an error or no answer means it is dead.
const keepaliveRequest = "keepalive@openssh.com"

// Dialer connects to the switch. It keeps the jump-host connection open and
// reuses it for later dials (it is not a NETCONF session); the connection to
// the switch is new for every Dial. Safe for concurrent use, although the
// provider serialises all use anyway.
type Dialer struct {
	cfg            Config // validated copy; Jump is nil here, see jump below
	timeout        time.Duration
	switchAddr     string // "host:port" as dialled and looked up in known_hosts
	knownHostsPath string // expanded path, for error messages
	knownHostsHint string // non-empty if the file's text encoding hides entries (see encodingHint)
	hostKeys       ssh.HostKeyCallback
	logf           func(format string, args ...any)

	// Jump host; jump is nil for a direct connection.
	jump       *JumpConfig // validated copy, Port defaulted, key path expanded
	jumpAddr   string
	jumpSigner ssh.Signer
	jumpAlgos  []string // host-key algorithms from known_hosts; nil means x/crypto's defaults

	// sem serialises Dial. It is a channel with room for one value used as
	// a lock: unlike sync.Mutex, a Dial waiting for it can give up when its
	// context is cancelled.
	sem chan struct{}

	mu         sync.Mutex  // guards jumpClient
	jumpClient *ssh.Client // cached jump-host connection, or nil
}

// New validates cfg, loads known_hosts and the jump host's private key, and
// returns a Dialer. It does not connect. Errors: missing host/user/password,
// port out of range, unreadable or unparsable known_hosts or key file,
// encrypted key without passphrase.
func New(cfg Config) (*Dialer, error) {
	var problems []string
	problems = append(problems, checkHost("switch host", cfg.Host)...)
	if cfg.Port < 1 || cfg.Port > 65535 {
		problems = append(problems, fmt.Sprintf("switch port %d is out of range (1-65535)", cfg.Port))
	}
	if cfg.User == "" {
		problems = append(problems, "switch username is empty")
	}
	if cfg.Password == "" {
		problems = append(problems, "switch password is empty")
	}
	if cfg.KnownHostsFile == "" {
		problems = append(problems, "known_hosts file is not set (it is required: host keys are always checked)")
	}
	if cfg.ConnectTimeout < 0 {
		problems = append(problems, fmt.Sprintf("connect timeout %s is negative", cfg.ConnectTimeout))
	}
	var jump *JumpConfig
	if cfg.Jump != nil {
		j := *cfg.Jump // copy, so later changes by the caller have no effect
		jump = &j
		if jump.Port == 0 {
			jump.Port = 22
		}
		problems = append(problems, checkHost("jump host", jump.Host)...)
		if jump.Port < 1 || jump.Port > 65535 {
			problems = append(problems, fmt.Sprintf("jump host port %d is out of range (1-65535)", jump.Port))
		}
		if jump.User == "" {
			problems = append(problems, "jump host username is empty")
		}
		if jump.PrivateKeyFile == "" {
			problems = append(problems, "jump host private key file is not set")
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("sshdial: invalid settings: %s", strings.Join(problems, "; "))
	}

	d := &Dialer{
		cfg:        cfg,
		timeout:    cfg.ConnectTimeout,
		switchAddr: net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		logf:       cfg.Logf,
		jump:       jump,
		sem:        make(chan struct{}, 1),
	}
	d.cfg.Jump = nil
	if d.timeout == 0 {
		d.timeout = DefaultConnectTimeout
	}
	if d.logf == nil {
		d.logf = func(string, ...any) {}
	}

	khPath, err := ExpandHome(cfg.KnownHostsFile)
	if err != nil {
		return nil, err
	}
	d.knownHostsPath = khPath
	d.knownHostsHint = encodingHint(khPath)
	if d.hostKeys, err = knownhosts.New(khPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("sshdial: known_hosts file %q does not exist. Create it and add the host keys "+
				"(the provider never adds keys itself): %w", khPath, err)
		}
		if d.knownHostsHint != "" {
			return nil, fmt.Errorf("sshdial: cannot load known_hosts file %q: %s: %w", khPath, d.knownHostsHint, err)
		}
		return nil, fmt.Errorf("sshdial: cannot load known_hosts file %q: %w", khPath, err)
	}

	if jump != nil {
		d.jumpAddr = net.JoinHostPort(jump.Host, strconv.Itoa(jump.Port))
		if jump.PrivateKeyFile, err = ExpandHome(jump.PrivateKeyFile); err != nil {
			return nil, err
		}
		if d.jumpSigner, err = loadSigner(jump.PrivateKeyFile, jump.PrivateKeyPassphrase); err != nil {
			return nil, err
		}
		jump.PrivateKeyPassphrase = "" // not needed after this; do not keep it around
		d.jumpAlgos = hostKeyAlgorithmsFor(knownKeyTypes(d.hostKeys, d.jumpAddr))
	}
	return d, nil
}

// checkHost reports problems with a host name or address. A port or
// brackets in the host are a common mistake ("192.0.2.10:830").
func checkHost(what, host string) []string {
	switch {
	case strings.TrimSpace(host) == "":
		return []string{what + " is empty"}
	case strings.ContainsAny(host, " \t/[]"):
		return []string{fmt.Sprintf("%s %q is not a host name or IP address", what, host)}
	case strings.Contains(host, ":") && net.ParseIP(host) == nil:
		return []string{fmt.Sprintf("%s %q looks like it includes a port; set the port separately", what, host)}
	}
	return nil
}

// encodingHint looks at the raw bytes of a known_hosts file for the two text
// encodings Windows tools produce that x/crypto's parser cannot handle, and
// returns advice, or "" if there is nothing wrong (or the file is
// unreadable, which knownhosts.New reports itself).
//
//   - UTF-16 (Windows PowerShell 5.1 writes it with > and >>): the parser
//     fails with an unhelpful "illegal base64 data".
//   - A UTF-8 byte-order mark (BOM, Notepad's "UTF-8 with BOM"): the parser
//     silently treats the mark as part of the host name on that line, so
//     the entry never matches and the host looks unknown while its line is
//     plainly in the file.
func encodingHint(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	const resave = `save it as UTF-8 without BOM (in Notepad: Save As, Encoding "UTF-8", not "UTF-8 with BOM" or "UTF-16")`
	switch {
	case bytes.IndexByte(data, 0) >= 0 || bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		return "the file contains UTF-16 text, which the known_hosts parser cannot read (Windows PowerShell 5.1 writes " +
			"UTF-16 with > and >>; use Add-Content to append a line instead): " + resave
	case bytes.Contains(data, []byte{0xEF, 0xBB, 0xBF}):
		return "the file contains a UTF-8 byte-order mark (BOM), which hides the entry on the line where it appears: " + resave
	}
	return ""
}

// loadSigner reads and parses the jump host's private key. It never puts
// key material or the passphrase into an error message.
func loadSigner(path, passphrase string) (ssh.Signer, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sshdial: cannot read the jump host private key file: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(pemBytes)
	// errors.As finds an error of a given type anywhere in a wrapped chain
	// and stores it in the variable; here we only need to know it is there.
	var missing *ssh.PassphraseMissingError
	switch {
	case err == nil:
		return signer, nil
	case errors.As(err, &missing):
		if passphrase == "" {
			return nil, fmt.Errorf("sshdial: the jump host private key %q is encrypted and no passphrase was given: "+
				"set the environment variable %s", path, passphraseEnvVar)
		}
		signer, err = ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
		if errors.Is(err, x509.IncorrectPasswordError) {
			return nil, fmt.Errorf("sshdial: the passphrase for the jump host private key %q is wrong (check %s)", path, passphraseEnvVar)
		}
		if err != nil {
			return nil, fmt.Errorf("sshdial: cannot decrypt the jump host private key %q: %w", path, err)
		}
		return signer, nil
	default:
		hint := "it must be an OpenSSH or PEM private key; convert a PuTTY .ppk key with PuTTYgen"
		if strings.HasSuffix(path, ".pub") {
			hint = "this looks like the PUBLIC key; give the private key file (without .pub)"
		}
		return nil, fmt.Errorf("sshdial: cannot parse the jump host private key %q (%s): %w", path, hint, err)
	}
}

// knownKeyTypes returns the key types (e.g. "ssh-ed25519", "ssh-rsa") that
// known_hosts holds for addr, in file order, or nil if it holds none.
//
// knownhosts has no lookup function, so this asks the normal callback to
// check a freshly generated key that cannot be in the file: the resulting
// *knownhosts.KeyError lists (in Want) every key the file does hold for
// addr. This only reads the in-memory copy of the file.
func knownKeyTypes(cb ssh.HostKeyCallback, addr string) []string {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil
	}
	fresh, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(cb(addr, &net.TCPAddr{IP: net.IPv4zero}, fresh), &keyErr) {
		return nil
	}
	var types []string
	for _, k := range keyErr.Want {
		if t := k.Key.Type(); !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	return types
}

// hostKeyAlgorithmsFor maps known_hosts key types to the host-key algorithms
// that can verify them. An RSA key ("ssh-rsa") can sign with SHA-512,
// SHA-256 or SHA-1; every other key type has one algorithm of the same name.
// It returns nil for no types, which leaves x/crypto's defaults in place (the
// host-key check then fails with "unknown host" as it should).
func hostKeyAlgorithmsFor(types []string) []string {
	var algos []string
	for _, t := range types {
		if t == ssh.KeyAlgoRSA {
			algos = append(algos, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA)
		} else {
			algos = append(algos, t)
		}
	}
	return algos
}

// Dial returns a new SSH client connected to the switch.
//
//   - Through a jump host: reuse the cached jump client if it is still alive
//     (checked with a keepalive request bounded by the connect timeout);
//     otherwise dial a new one. Never retries a failed dial.
//   - The switch leg uses HostKeyAlgorithms = SwitchHostKeyAlgorithms() and
//     a known_hosts callback; the jump leg uses the algorithms of the keys
//     known_hosts holds for the jump host (so a host with only an ed25519
//     entry is not offered RSA first and rejected with a confusing error).
//   - ctx cancels the dial; ConnectTimeout bounds each leg.
//   - Errors wrap the sentinels above and say which leg failed.
//
// The switch gets exactly one password attempt per Dial: if it rejects the
// password, Dial fails without sending it again (by keyboard-interactive or
// in a second prompt round), so a wrong password costs one of FSOS's few
// attempts, not two or three.
//
// The caller owns the returned client and must Close it.
func (d *Dialer) Dial(ctx context.Context) (*ssh.Client, error) {
	if d == nil || d.hostKeys == nil {
		return nil, errors.New("sshdial: Dial on a Dialer that was not created with New")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("sshdial: dial to the switch %s cancelled before it started: %w", d.switchAddr, err)
	}
	select {
	case d.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("sshdial: dial to the switch %s cancelled while waiting for another dial: %w", d.switchAddr, ctx.Err())
	}
	defer func() { <-d.sem }()

	if d.jump == nil {
		return d.dialSwitch(ctx, nil)
	}
	jc, err := d.jumpConn(ctx)
	if err != nil {
		return nil, err
	}
	return d.dialSwitch(ctx, jc)
}

// Close closes the cached jump-host connection, if any. Clients returned by
// Dial are not affected (closing the jump connection does, however, break
// their underlying stream). A later Dial opens a new jump connection.
func (d *Dialer) Close() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	jc := d.jumpClient
	d.jumpClient = nil
	d.mu.Unlock()
	if jc == nil {
		return nil
	}
	if err := jc.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// jumpConn returns the cached jump-host connection if it answers a
// keepalive, or else a new one. A dead cached connection is closed and
// replaced; that is a new connection for a new operation, not a retry.
func (d *Dialer) jumpConn(ctx context.Context) (*ssh.Client, error) {
	d.mu.Lock()
	jc := d.jumpClient
	d.mu.Unlock()
	if jc != nil {
		err := d.ping(ctx, jc)
		if err == nil {
			d.logf("jump host %s: reusing the open connection", d.jumpAddr)
			return jc, nil
		}
		if ctx.Err() != nil {
			return nil, &dialError{
				msg:  fmt.Sprintf("jump host %s: cancelled while checking the open connection: %v", d.jumpAddr, ctx.Err()),
				errs: []error{ErrJump, ctx.Err()},
			}
		}
		d.logf("jump host %s: the open connection is dead (%v); opening a new one", d.jumpAddr, err)
		d.dropJump(jc)
	}
	jc, err := d.dialJump(ctx)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.jumpClient = jc
	d.mu.Unlock()
	return jc, nil
}

// ping sends one keepalive request on c and waits at most the connect
// timeout (or until ctx ends) for the answer.
func (d *Dialer) ping(ctx context.Context, c *ssh.Client) error {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	// SendRequest blocks until the reply arrives or the connection closes,
	// so it runs in its own goroutine; the buffered channel lets that
	// goroutine finish even if nobody is waiting any more.
	res := make(chan error, 1)
	go func() {
		_, _, err := c.SendRequest(keepaliveRequest, true, nil)
		res <- err
	}()
	select {
	case err := <-res:
		return err
	case <-ctx.Done():
		return fmt.Errorf("no answer to a keepalive within %s: %w", d.timeout, ctx.Err())
	}
}

// dropJump forgets jc if it is still the cached connection, and closes it.
func (d *Dialer) dropJump(jc *ssh.Client) {
	d.mu.Lock()
	if d.jumpClient == jc {
		d.jumpClient = nil
	}
	d.mu.Unlock()
	_ = jc.Close()
}

// dialJump opens a new SSH connection to the jump host (public-key login).
func (d *Dialer) dialJump(ctx context.Context) (*ssh.Client, error) {
	l := leg{desc: "jump host " + d.jumpAddr, jump: true, host: d.jump.Host, port: d.jump.Port}
	legCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	pub := d.jumpSigner.PublicKey()
	algos := "x/crypto defaults (known_hosts has no entry for it)"
	if len(d.jumpAlgos) > 0 {
		algos = strings.Join(d.jumpAlgos, ",")
	}
	d.logf("jump host %s: connecting as %q with key %s %s; host-key algorithms %s",
		d.jumpAddr, d.jump.User, pub.Type(), ssh.FingerprintSHA256(pub), algos)

	nd := net.Dialer{Timeout: d.timeout}
	conn, err := nd.DialContext(legCtx, "tcp", d.jumpAddr)
	if err != nil {
		return nil, d.fail(l, ctx, legCtx, nil, err)
	}
	hk := &hostKeyCheck{cb: d.hostKeys}
	cfg := &ssh.ClientConfig{
		User:              d.jump.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(d.jumpSigner)},
		HostKeyCallback:   hk.check,
		HostKeyAlgorithms: d.jumpAlgos,
	}
	client, err := handshake(legCtx, conn, d.jumpAddr, cfg)
	if err != nil {
		return nil, d.fail(l, ctx, legCtx, hk, err)
	}
	d.logf("jump host %s: connected; host-key algorithm %s, server %q",
		d.jumpAddr, negotiatedHostKey(client), client.ServerVersion())
	return client, nil
}

// dialSwitch opens the SSH connection to the switch: directly when jc is
// nil, otherwise through a TCP stream the jump host opens for us.
func (d *Dialer) dialSwitch(ctx context.Context, jc *ssh.Client) (*ssh.Client, error) {
	l := leg{desc: "switch " + d.switchAddr, host: d.cfg.Host, port: d.cfg.Port}
	if jc != nil {
		l.desc += " (via jump host " + d.jumpAddr + ")"
	}
	legCtx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()

	var conn net.Conn
	var err error
	if jc == nil {
		d.logf("switch %s: connecting directly as %q", d.switchAddr, d.cfg.User)
		nd := net.Dialer{Timeout: d.timeout}
		if conn, err = nd.DialContext(legCtx, "tcp", d.switchAddr); err != nil {
			return nil, d.fail(l, ctx, legCtx, nil, err)
		}
	} else {
		d.logf("switch %s: asking jump host %s to open a TCP connection to it", d.switchAddr, d.jumpAddr)
		if conn, err = jc.DialContext(legCtx, "tcp", d.switchAddr); err != nil {
			var oce *ssh.OpenChannelError
			if !errors.As(err, &oce) && legCtx.Err() == nil {
				// Not a refusal but a broken jump connection: forget it, so
				// the next operation opens a new one.
				d.dropJump(jc)
			}
			return nil, d.failForward(ctx, legCtx, err)
		}
		d.logf("switch %s: connecting as %q through the jump host", d.switchAddr, d.cfg.User)
	}

	hk := &hostKeyCheck{cb: d.hostKeys}
	login := &switchLogin{password: d.cfg.Password, logf: d.logf}
	client, err := handshake(legCtx, conn, d.switchAddr, d.switchConfig(hk, login))
	if err != nil {
		// Safe to read: x/crypto runs the login on this goroutine, inside
		// handshake, which has returned.
		l.passwordSent = login.answered
		return nil, d.fail(l, ctx, legCtx, hk, err)
	}
	d.logf("switch %s: connected; host-key algorithm %s, server %q",
		d.switchAddr, negotiatedHostKey(client), client.ServerVersion())
	return client, nil
}

// switchConfig is the SSH client configuration for the switch: password
// (or keyboard-interactive answered with the password), no public keys, no
// agent, explicit RSA host-key algorithms. login holds the state of this one
// login; the caller reads it afterwards to know whether the password was sent.
func (d *Dialer) switchConfig(hk *hostKeyCheck, login *switchLogin) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User: d.cfg.User,
		Auth: []ssh.AuthMethod{
			ssh.PasswordCallback(login.passwordMethod),
			ssh.KeyboardInteractive(login.keyboardInteractive),
		},
		AuthCallback:      login.next,
		HostKeyCallback:   hk.check,
		HostKeyAlgorithms: SwitchHostKeyAlgorithms(),
	}
}

// authStop ends the switch login early; Dial reports it as ErrAuth. partial
// is set when the switch accepted the password but wants a further step.
type authStop struct {
	reason  string
	partial bool
}

func (e *authStop) Error() string { return e.reason }

// switchLogin holds the state of one login to the switch. It makes sure the
// password is sent at most ONCE per connection: after a rejection, sending
// it again (by keyboard-interactive, or in a second prompt round) would only
// use up another of the switch's few attempts. x/crypto calls these methods
// one at a time on the dialling goroutine, so no locking is needed.
type switchLogin struct {
	password string
	logf     func(format string, args ...any)
	answered bool      // the password has been sent once
	stop     *authStop // set when keyboardInteractive refused a second round
}

func (s *switchLogin) passwordMethod() (string, error) {
	s.logf("switch auth: password")
	s.answered = true
	return s.password, nil
}

// keyboardInteractive answers the switch's prompts with the password. A
// round with no prompts (just a message) is answered with nothing. A prompt
// the switch would echo (such as "Username:") is not a password prompt, and
// the password typed into it could end up in a log, so the login stops
// instead of answering it.
func (s *switchLogin) keyboardInteractive(_, _ string, questions []string, echos []bool) ([]string, error) {
	if len(questions) == 0 {
		return nil, nil
	}
	for i, echo := range echos {
		if echo {
			s.stop = &authStop{reason: fmt.Sprintf("the switch's keyboard-interactive login asks %q, a prompt it echoes, "+
				"so not a password prompt; the password was not sent", questions[i])}
			return nil, s.stop
		}
	}
	if s.answered {
		s.stop = &authStop{reason: fmt.Sprintf("the switch prompted again (%q) after the password was sent, which means it "+
			"rejected it; not answering a second time", questions)}
		return nil, s.stop
	}
	s.logf("switch auth: keyboard-interactive, %d prompt(s) %q, each answered with the password", len(questions), questions)
	s.answered = true
	answers := make([]string, len(questions))
	for i := range answers {
		answers[i] = s.password
	}
	return answers, nil
}

// next is the ClientConfig.AuthCallback. x/crypto calls it before each
// login attempt after the initial "none" request; returning an error ends the
// login, returning (nil, nil) lets x/crypto pick the next method from
// ClientConfig.Auth.
func (s *switchLogin) next(ac *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
	if s.stop != nil {
		return nil, s.stop
	}
	if len(ac.PartialSuccessMethods) > 0 {
		return nil, &authStop{partial: true, reason: fmt.Sprintf("the switch accepted %v but asks for a further login step "+
			"(it offers %v); only a single password login is supported", ac.PartialSuccessMethods, ac.AllowedMethods)}
	}
	for _, m := range ac.TriedMethods {
		if m == "password" || m == "keyboard-interactive" {
			return nil, &authStop{reason: fmt.Sprintf("the switch rejected the password (method %s)", m)}
		}
	}
	if !slices.Contains(ac.AllowedMethods, "password") && !slices.Contains(ac.AllowedMethods, "keyboard-interactive") {
		return nil, &authStop{reason: fmt.Sprintf("the switch offers only the login methods %v; the provider logs in to the "+
			"switch with a password only", ac.AllowedMethods)}
	}
	return nil, nil
}

// handshake runs the SSH handshake and login on conn and returns the client.
// legCtx bounds it: a stream forwarded by the jump host has no deadlines, so
// the only way to interrupt a stalled handshake is to close the connection.
func handshake(legCtx context.Context, conn net.Conn, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	// context.AfterFunc runs the function in its own goroutine once legCtx
	// is done; stop() cancels that and reports false if it already ran.
	stop := context.AfterFunc(legCtx, func() { _ = conn.Close() })
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if !stop() {
		// legCtx ended during the handshake and conn is (being) closed,
		// even if the handshake happened to finish just in time. Whatever
		// x/crypto reports now is a consequence of that close (during the
		// login even "the switch rejected the password", because the
		// broken attempt counts as failed), so report the deadline instead.
		if err == nil {
			_ = c.Close()
		}
		return nil, fmt.Errorf("the connection was closed when the time ran out, during the SSH handshake or login: %w", legCtx.Err())
	}
	if err != nil {
		return nil, err // NewClientConn has closed conn
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// negotiatedHostKey returns the host-key algorithm the handshake agreed on.
func negotiatedHostKey(c *ssh.Client) string {
	// A type assertion asks whether the value behind an interface also has
	// more methods; x/crypto's connection does, from v0.20 or so.
	if am, ok := c.Conn.(ssh.AlgorithmsConnMetadata); ok {
		return am.Algorithms().HostKey
	}
	return "(unknown)"
}

// hostKeyCheck wraps the known_hosts callback for one handshake and records
// what the server presented and what known_hosts said, so a failure can be
// explained precisely (key, fingerprint, file). The mutex is needed because
// x/crypto calls the callback on its own goroutine.
type hostKeyCheck struct {
	cb ssh.HostKeyCallback

	mu        sync.Mutex
	presented ssh.PublicKey
	err       error
}

func (h *hostKeyCheck) check(hostname string, remote net.Addr, key ssh.PublicKey) error {
	err := h.cb(hostname, remote, key)
	h.mu.Lock()
	h.presented, h.err = key, err
	h.mu.Unlock()
	return err
}

func (h *hostKeyCheck) result() (ssh.PublicKey, error) {
	if h == nil {
		return nil, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.presented, h.err
}

// dialError is the error Dial returns: a complete message, plus the sentinel
// classes and the underlying causes.
type dialError struct {
	msg  string
	errs []error
}

func (e *dialError) Error() string { return e.msg }

// Unwrap returning a slice is how one error wraps several (Go 1.20+):
// errors.Is and errors.As look through each of them.
func (e *dialError) Unwrap() []error { return e.errs }

// leg describes one SSH connection for error messages.
type leg struct {
	desc string // "jump host 198.51.100.5:22" or "switch 192.0.2.10:830 (via ...)"
	jump bool
	host string
	port int
	// passwordSent: the switch's password went out before the failure, so
	// the attempt may count against the switch's few login attempts.
	passwordSent bool
}

// fail classifies a failed dial or handshake on leg l. The checks go from
// the most definite sign (what known_hosts said) to the least.
//
// A timeout or cancellation is checked BEFORE the login: our deadline closes
// the connection, x/crypto then records the password attempt as failed, and
// the login callback would otherwise report "the switch rejected the
// password" for what was really a slow switch or a cancelled operation.
func (d *Dialer) fail(l leg, parent, legCtx context.Context, hk *hostKeyCheck, err error) error {
	var errs []error
	if l.jump {
		errs = append(errs, ErrJump)
	}
	presented, khErr := hk.result()
	var keyErr *knownhosts.KeyError
	var revoked *knownhosts.RevokedError
	var algoErr *ssh.AlgorithmNegotiationError
	var stop *authStop
	var class, detail string
	pwNote := ""
	if l.passwordSent {
		pwNote = " The password had been sent before that, so this may have used one of the switch's few login " +
			"attempts (ip ssh authentication-retries)."
	}
	switch {
	case errors.As(khErr, &keyErr) && len(keyErr.Want) == 0:
		errs = append(errs, ErrUnknownHostKey, khErr)
		class, detail = ErrUnknownHostKey.Error(), d.unknownHostText(l, presented)
	case errors.As(khErr, &keyErr):
		errs = append(errs, ErrHostKeyMismatch, khErr)
		class, detail = ErrHostKeyMismatch.Error(), d.mismatchText(l, presented, keyErr.Want)
	case errors.As(khErr, &revoked):
		errs = append(errs, ErrHostKeyMismatch, khErr)
		class = ErrHostKeyMismatch.Error()
		detail = fmt.Sprintf("!!! the host key it presented (%s %s) is marked @revoked in %s (line %d). "+
			"Do not connect to this host until you know why.",
			presented.Type(), ssh.FingerprintSHA256(presented), revoked.Revoked.Filename, revoked.Revoked.Line)
	case errors.As(err, &algoErr) && algoErr.What == "host key":
		var changed bool
		detail, changed = d.hostKeyAlgoText(l, algoErr)
		class = "no usable host key"
		if changed {
			errs = append(errs, ErrHostKeyMismatch)
			class = ErrHostKeyMismatch.Error()
		}
	case parent.Err() != nil:
		errs = append(errs, parent.Err())
		class = "cancelled"
		detail = fmt.Sprintf("the dial was cancelled (%v); the connection was dropped.%s", parent.Err(), pwNote)
	case legCtx.Err() != nil || isNetTimeout(err):
		errs = append(errs, ErrTimeout)
		class = ErrTimeout.Error()
		detail = fmt.Sprintf("no SSH login within the connect timeout of %s (it covers the TCP connection, the SSH "+
			"handshake and the login); the connection was dropped and not retried. Last error: %v.%s", d.timeout, err, pwNote)
	case errors.As(err, &stop) || isAuthFailure(err):
		errs = append(errs, ErrAuth)
		class, detail = ErrAuth.Error(), d.authText(l, err)
	case l.passwordSent:
		// The switch hung up (a disconnect message or a closed connection)
		// in answer to the password. OpenSSH, and x/crypto's server, do that
		// after the last allowed failure; treat it as the rejection it
		// almost certainly is, so the password is checked first.
		errs = append(errs, ErrAuth)
		class = ErrAuth.Error()
		detail = d.authText(l, fmt.Errorf("the switch ended the connection in answer to the password (%v). That "+
			"usually means it rejected the password; if the password is right, the switch may be refusing more "+
			"SSH sessions", err))
	default:
		class, detail = "connection failed", err.Error()
		if closedByPeer(err) {
			detail += ". The server closed the connection during the SSH handshake, before the login completed"
			if !l.jump {
				detail += " (no password had been sent)"
			}
			detail += ". It may be refusing new SSH connections (a limit on sessions, or an access list), or the port " +
				"may not belong to an SSH server."
		}
	}
	errs = append(errs, err)
	return &dialError{msg: fmt.Sprintf("%s: %s: %s", l.desc, class, detail), errs: errs}
}

// failForward classifies a failure of the jump host to open the TCP stream to
// the switch (a "direct-tcpip" channel). It always wraps ErrJump.
func (d *Dialer) failForward(parent, legCtx context.Context, err error) error {
	prefix := fmt.Sprintf("jump host %s: opening a TCP connection to the switch %s", d.jumpAddr, d.switchAddr)
	errs := []error{ErrJump}
	var oce *ssh.OpenChannelError
	var detail string
	switch {
	case parent.Err() != nil:
		errs = append(errs, parent.Err())
		detail = fmt.Sprintf("cancelled (%v)", parent.Err())
	case legCtx.Err() != nil:
		errs = append(errs, ErrTimeout)
		detail = fmt.Sprintf("%v: the jump host did not open it within %s. Is the switch reachable from the jump host, "+
			"and is NETCONF listening on port %d?", ErrTimeout, d.timeout, d.cfg.Port)
	case errors.As(err, &oce) && oce.Reason == ssh.Prohibited:
		detail = fmt.Sprintf("the jump host refused (%v). Its sshd may forbid TCP forwarding "+
			"(AllowTcpForwarding, PermitOpen)", err)
	case errors.As(err, &oce) && oce.Reason == ssh.ConnectionFailed:
		detail = fmt.Sprintf("the jump host could not connect (%v). Is the switch reachable from the jump host, "+
			"and is NETCONF listening on port %d?", err, d.cfg.Port)
	default:
		detail = fmt.Sprintf("the jump host connection failed (%v); the next operation opens a new one "+
			"(nothing is retried now)", err)
	}
	errs = append(errs, err)
	return &dialError{msg: prefix + ": " + detail, errs: errs}
}

// unknownHostText explains a host that known_hosts has no entry for.
func (d *Dialer) unknownHostText(l leg, presented ssh.PublicKey) string {
	key := KnownHostsKey(l.host, l.port)
	var b strings.Builder
	fmt.Fprintf(&b, "%s has no entry for %q. ", d.knownHostsPath, key)
	if presented != nil {
		where := "on the switch console, or from a record you already trust"
		if l.jump {
			where = "on the jump host itself, e.g. ssh-keygen -l -f on its /etc/ssh/ssh_host_*_key.pub, or from its administrator"
		}
		fmt.Fprintf(&b, "The server presented a host key of type %s with fingerprint %s. ", presented.Type(), ssh.FingerprintSHA256(presented))
		fmt.Fprintf(&b, "Check that fingerprint out of band (%s) BEFORE trusting it; "+
			"if it matches, add this line to %s:\n%s\n",
			where, d.knownHostsPath, knownhosts.Line([]string{net.JoinHostPort(l.host, strconv.Itoa(l.port))}, presented))
	}
	if l.port != 22 {
		fmt.Fprintf(&b, "Entries are per port: an entry for %q (port 22, e.g. from interactive SSH) does not match %q. ",
			KnownHostsKey(l.host, 22), key)
	}
	if d.knownHostsHint != "" {
		fmt.Fprintf(&b, "If the entry is already there: %s. ", d.knownHostsHint)
	}
	b.WriteString("The provider never adds keys itself and cannot skip this check.")
	return b.String()
}

// mismatchText explains, loudly, a host whose key differs from known_hosts.
func (d *Dialer) mismatchText(l leg, presented ssh.PublicKey, want []knownhosts.KnownKey) string {
	var b strings.Builder
	b.WriteString("!!! WARNING: THE HOST KEY HAS CHANGED. This is what a man-in-the-middle attack looks like. ")
	if presented != nil {
		fmt.Fprintf(&b, "The server presented a host key of type %s with fingerprint %s, ", presented.Type(), ssh.FingerprintSHA256(presented))
	}
	fmt.Fprintf(&b, "but %s holds for %q:", d.knownHostsPath, KnownHostsKey(l.host, l.port))
	sameType := false
	for _, k := range want {
		fmt.Fprintf(&b, " [line %d: %s %s]", k.Line, k.Key.Type(), ssh.FingerprintSHA256(k.Key))
		if presented != nil && k.Key.Type() == presented.Type() {
			sameType = true
		}
	}
	b.WriteString(". ")
	if presented != nil && !sameType {
		fmt.Fprintf(&b, "None of those is of type %s, so the host may simply have a second key type: confirm out of "+
			"band which keys it really has before adding anything. ", presented.Type())
	}
	b.WriteString("Do not connect, and do not replace the entry, until you have confirmed out of band why the key changed.")
	return b.String()
}

// authText explains a rejected login.
func (d *Dialer) authText(l leg, err error) string {
	if l.jump {
		pub := d.jumpSigner.PublicKey()
		return fmt.Sprintf("the jump host rejected the key %s (%s %s) for user %q. Check that its public key is in "+
			"that user's authorized_keys on the jump host. (%v)",
			d.jump.PrivateKeyFile, pub.Type(), ssh.FingerprintSHA256(pub), d.jump.User, err)
	}
	var stop *authStop
	switch {
	case errors.As(err, &stop) && stop.partial:
		return fmt.Sprintf("%v. User %q.", stop, d.cfg.User)
	case !l.passwordSent:
		return fmt.Sprintf("%v. User %q; the password was not sent.", unwrapAuth(err), d.cfg.User)
	}
	return fmt.Sprintf("%v. User %q; the provider made one password attempt and never retries. FSOS allows only "+
		"a few failed logins per connection (ip ssh authentication-retries, default 3), so check the password "+
		"before the next run.", unwrapAuth(err), d.cfg.User)
}

// hostKeyAlgoText explains a handshake that failed because the server offers
// none of the host-key algorithms we accept, so it never even showed its key.
// changed reports whether known_hosts holds keys for the host: then the host
// cannot prove the identity known_hosts recorded, which is a changed host key
// (ErrHostKeyMismatch), however it came about.
func (d *Dialer) hostKeyAlgoText(l leg, e *ssh.AlgorithmNegotiationError) (text string, changed bool) {
	key := KnownHostsKey(l.host, l.port)
	known := knownKeyTypes(d.hostKeys, net.JoinHostPort(l.host, strconv.Itoa(l.port)))
	if len(known) > 0 {
		return fmt.Sprintf("!!! WARNING: %s holds only keys of type %v for %q, but the server offers only the host-key "+
			"algorithms %v, so it cannot prove it is the host known_hosts recorded. Either its host keys were replaced, "+
			"or this is not that host (which is what a man-in-the-middle attack can look like). Do not connect, and do "+
			"not change known_hosts, until you have confirmed out of band which host keys it really has.",
			d.knownHostsPath, known, key, e.RequestedAlgorithms), true
	}
	if !l.jump {
		return fmt.Sprintf("the server offers only the host-key algorithms %v, but the provider accepts only RSA host keys "+
			"from the switch (%v). Check that %s really is the switch.", e.RequestedAlgorithms, e.SupportedAlgorithms, key), false
	}
	return e.Error(), false
}

// unwrapAuth returns the most readable form of a login failure.
func unwrapAuth(err error) error {
	var stop *authStop
	if errors.As(err, &stop) {
		return stop
	}
	return err
}

// isAuthFailure recognises x/crypto's "no method left" error and the
// disconnect a server sends after too many failures (OpenSSH writes "Too
// many authentication failures", x/crypto's server "too many ...").
func isAuthFailure(err error) bool {
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "unable to authenticate") || strings.Contains(s, "too many authentication failures")
}

// closedByPeer reports whether err shows the server ending the connection:
// end of stream, or a socket read or write that failed (a reset). The reset
// is matched through *net.OpError rather than an errno, because the errno
// differs between Linux (ECONNRESET) and Windows (WSAECONNRESET). Our own
// closes (timeout, cancellation) are classified before this is asked.
func closedByPeer(err error) bool {
	var oe *net.OpError
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		(errors.As(err, &oe) && (oe.Op == "read" || oe.Op == "write") && !oe.Timeout())
}

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// StartKeepalive sends an SSH keepalive request ("keepalive@openssh.com",
// want-reply true) on c every interval until stop is called or a request
// fails. If a request fails or gets no answer within interval, onDead (if
// non-nil) is called once. stop is idempotent and waits for the goroutine to
// exit. A non-positive interval starts nothing and returns a no-op stop.
//
// onDead runs on the keepalive goroutine after its loop has ended, and stop
// does not wait for onDead to return, so onDead may itself call stop without
// deadlocking. StartKeepalive never closes c; the caller does that.
func StartKeepalive(c *ssh.Client, interval time.Duration, onDead func(error)) (stop func()) {
	if interval <= 0 || c == nil {
		return func() {}
	}
	done := make(chan struct{})   // closed by stop
	exited := make(chan struct{}) // closed when the loop has ended
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				close(exited)
				return
			case <-ticker.C:
			}
			err := keepaliveOnce(c, interval, done)
			if err == nil {
				continue
			}
			close(exited)
			select {
			case <-done: // stopped meanwhile: the caller is closing c, not a failure
			default:
				if onDead != nil {
					onDead(err)
				}
			}
			return
		}
	}()
	// sync.Once makes stop safe to call any number of times.
	var once sync.Once
	return func() {
		once.Do(func() { close(done) })
		<-exited
	}
}

// keepaliveOnce sends one keepalive and waits up to timeout for the answer.
// It returns nil early if done is closed.
func keepaliveOnce(c *ssh.Client, timeout time.Duration, done <-chan struct{}) error {
	res := make(chan error, 1) // buffered: the sender never blocks
	go func() {
		_, _, err := c.SendRequest(keepaliveRequest, true, nil)
		res <- err
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case err := <-res:
		if err != nil {
			return fmt.Errorf("ssh keepalive failed: %w", err)
		}
		return nil
	case <-t.C:
		return fmt.Errorf("no answer to an ssh keepalive within %s", timeout)
	case <-done:
		return errors.New("keepalive stopped")
	}
}

// ExpandHome replaces a leading "~" or "~/" (or "~\" on Windows) with the
// user's home directory (os.UserHomeDir). Other paths are returned unchanged.
func ExpandHome(path string) (string, error) {
	rest, ok := strings.CutPrefix(path, "~")
	if !ok || (rest != "" && rest[0] != '/' && (os.PathSeparator != '\\' || rest[0] != '\\')) {
		return path, nil // not "~", "~/..." or (Windows) "~\..."; "~user" is not supported
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("sshdial: cannot expand %q: %w", path, err)
	}
	if rest == "" {
		return home, nil
	}
	return filepath.Join(home, rest[1:]), nil
}

// DefaultKnownHostsFile returns ~/.ssh/known_hosts, which on Windows is
// %USERPROFILE%\.ssh\known_hosts.
func DefaultKnownHostsFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("sshdial: cannot find the home directory for the default known_hosts file: %w", err)
	}
	return filepath.Join(home, ".ssh", "known_hosts"), nil
}

// KnownHostsKey returns the key under which known_hosts stores host:port, as
// knownhosts.Normalize does: "192.0.2.10" for port 22,
// "[192.0.2.10]:830" otherwise. Used in error messages.
func KnownHostsKey(host string, port int) string {
	return knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))
}
