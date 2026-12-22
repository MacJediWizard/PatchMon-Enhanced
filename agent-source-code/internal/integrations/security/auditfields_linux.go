//go:build linux

package security

import (
	"encoding/hex"
	"strconv"
	"strings"
)

// Parsing of Linux audit.log text, used by the audit checks and mac_denials.

// splitAuditLine splits "[node=N ]type=T msg=audit(TIME:SERIAL): BODY". sec
// is TIME's whole seconds, 0 when it does not parse.
func splitAuditLine(s string) (typ, serial, body string, sec int64, ok bool) {
	if strings.HasPrefix(s, "node=") {
		if _, rest, found := strings.Cut(s, " "); found {
			s = rest
		}
	}
	rest, found := strings.CutPrefix(s, "type=")
	if !found {
		return "", "", "", 0, false
	}
	typ, rest, found = strings.Cut(rest, " msg=audit(")
	if !found {
		return "", "", "", 0, false
	}
	stamp, body, found := strings.Cut(rest, "):")
	if !found {
		return "", "", "", 0, false
	}
	when, serial, found := strings.Cut(stamp, ":")
	if !found || serial == "" {
		return "", "", "", 0, false
	}
	whole, _, _ := strings.Cut(when, ".")
	sec, _ = strconv.ParseInt(whole, 10, 64)
	return typ, serial, strings.TrimPrefix(body, " "), sec, true
}

// auditFields parses "k=v k2="v2" ..." pairs. In enriched logs the fields
// after \x1d repeat ids as names, with upper-case keys. Values keep their
// quotes so auditString can tell quoted text from hex.
func auditFields(body string) map[string]string {
	out := map[string]string{}
	body = strings.ReplaceAll(body, "\x1d", " ")
	for len(body) > 0 {
		body = strings.TrimLeft(body, " ")
		eq := strings.IndexByte(body, '=')
		if eq <= 0 {
			break
		}
		k := body[:eq]
		if strings.IndexByte(k, ' ') >= 0 {
			// A bare word without a value: skip it.
			body = body[strings.IndexByte(k, ' ')+1:]
			continue
		}
		body = body[eq+1:]
		var v string
		if len(body) > 0 && (body[0] == '"' || body[0] == '\'') {
			end := strings.IndexByte(body[1:], body[0])
			if end < 0 {
				v, body = body, ""
			} else {
				v, body = body[:end+2], body[end+2:]
			}
		} else if sp := strings.IndexByte(body, ' '); sp >= 0 {
			v, body = body[:sp], body[sp:]
		} else {
			v, body = body, ""
		}
		if _, dup := out[k]; !dup {
			out[k] = v
		}
	}
	return out
}

// auditString decodes an audit text value: "quoted", hex for text with
// spaces or control characters, or (null).
func auditString(v string) string {
	switch {
	case v == "" || v == "(null)" || v == "(none)":
		return ""
	case len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0]:
		return v[1 : len(v)-1]
	}
	if len(v)%2 == 0 {
		if b, err := hex.DecodeString(v); err == nil {
			return string(b)
		}
	}
	return v
}
