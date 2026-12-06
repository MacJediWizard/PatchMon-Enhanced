package insights

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Output limits. Text is stored as plain text; every place that shows it
// (React, the email and notification templates) escapes it there.
const (
	MaxItemRunes  = 400
	MaxTitleRunes = 90
	maxReplyBytes = 64 << 10
)

var linkRe = regexp.MustCompile(`(?i)\b(?:https?|ftp|file)://\S+|\bwww\.\S+`)

// Validate parses a model reply strictly. The reply must be one JSON object
// {"items":[{"text":"...","cited_ids":["..."]}]} (plus "title" when
// wantTitle). Unknown fields fail it. Cited ids not in known are removed, and
// an item left with none is dropped, so every statement shown is tied to data
// the model was given. Text loses control characters and links and is cut to
// length.
//
// It returns nil and a reason when nothing usable is left. With allowEmpty,
// a reply that lists no items at all is valid and means nothing stood out.
func Validate(reply string, known map[string]bool, maxItems int, wantTitle, allowEmpty bool) (*Output, string) {
	raw, ok := extractObject(reply)
	if !ok {
		return nil, "the reply was not a JSON object"
	}
	var parsed Output
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return nil, "the reply did not match the expected format"
	}
	if dec.More() {
		return nil, "the reply had more than one JSON object"
	}

	out := &Output{Items: []Item{}}
	if wantTitle {
		out.Title = cleanText(parsed.Title, MaxTitleRunes)
		if out.Title == "" {
			return nil, "the reply had no title"
		}
	}
	for _, it := range parsed.Items {
		if maxItems > 0 && len(out.Items) >= maxItems {
			break
		}
		text := cleanText(it.Text, MaxItemRunes)
		if text == "" {
			continue
		}
		var ids []string
		for _, id := range it.CitedIDs {
			id = strings.TrimSpace(id)
			if known[id] && !contains(ids, id) {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			continue
		}
		out.Items = append(out.Items, Item{Text: text, CitedIDs: ids})
	}
	if len(out.Items) == 0 {
		if allowEmpty && len(parsed.Items) == 0 {
			return out, ""
		}
		return nil, "no statement in the reply cited the data it was given"
	}
	return out, ""
}

// extractObject finds the JSON object in a reply, allowing for a code fence
// or a sentence around it.
func extractObject(reply string) ([]byte, bool) {
	if len(reply) > maxReplyBytes {
		return nil, false
	}
	start := strings.IndexByte(reply, '{')
	end := strings.LastIndexByte(reply, '}')
	if start < 0 || end <= start {
		return nil, false
	}
	return []byte(reply[start : end+1]), true
}

// cleanText makes model text safe to store and show as plain text: no
// control characters, no links, single spaces, at most max runes.
func cleanText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError {
			return -1
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			if r == '\n' || r == '\t' || r == '\r' {
				return ' '
			}
			return -1
		}
		return r
	}, s)
	s = linkRe.ReplaceAllString(s, "[link removed]")
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > max {
		r := []rune(s)
		s = strings.TrimSpace(string(r[:max-1])) + "…"
	}
	return s
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
