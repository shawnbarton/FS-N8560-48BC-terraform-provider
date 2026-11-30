package netconf

import (
	"context"
	"regexp"
)

// Every RPC is logged at debug level.
// With TF_LOG=DEBUG (or TF_LOG_PROVIDER=DEBUG) Terraform prints lines whose
// message starts with "fsnetconf":
//
//	fsnetconf session open     session_id, other_sessions, confirmed_commit, …
//	fsnetconf send             session_id, bytes, xml       (every message sent, after the wire guard)
//	fsnetconf recv             session_id, bytes, xml       (every reply)
//	fsnetconf rpc              session_id, op, datastore, filter=present|none, ms, result
//	fsnetconf session closed   session_id, how, rpcs, reads, reads_with_filter
//
// so an operator can check that every read had a filter and every session was
// closed with <close-session>.

// sensitiveElement matches the content of elements whose name suggests a
// secret (password, key, secret, community). The provider never reads such
// leaves, but replies are logged, so redact defensively. The content may be
// plain text, CDATA sections and comments (a switch may wrap a key in
// CDATA), up to the element's end tag.
var sensitiveElement = regexp.MustCompile(`(<(?:[\w.\-]+:)?[\w.\-]*(?:password|passwd|secret|key|community)[\w.\-]*(?:\s[^>]*)?>)((?:[^<]|<!\[CDATA\[(?s:.*?)\]\]>|<!--(?s:.*?)-->)*)(</)`)

// redactXML replaces the text of sensitive-looking elements with "REDACTED".
func redactXML(b []byte) string {
	return sensitiveElement.ReplaceAllString(string(b), "${1}REDACTED${3}")
}

// nopLogger discards everything; used when the caller passes nil.
type nopLogger struct{}

func (nopLogger) Debug(context.Context, string, map[string]any) {}
func (nopLogger) Warn(context.Context, string, map[string]any)  {}
