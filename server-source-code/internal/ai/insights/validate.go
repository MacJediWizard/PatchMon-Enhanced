package insights

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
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

// Rules say how a reply is checked.
type Rules struct {
	Known      map[string]bool // ids the reply may cite
	MaxItems   int
	WantTitle  bool            // incident naming: a title is required
	AllowEmpty bool            // review: an empty list means nothing stood out
	Verdicts   []string        // non-nil: a verdict is required and must be one of these; nil: none allowed
	MustCite   bool            // CiteFrom applies: every kept item cites at least one id from it
	CiteFrom   map[string]bool // subset of Known an item must cite from when MustCite
	MaxRunes   int             // item length; 0 means MaxItemRunes
}

// replyOutput is what the model may send. Downgraded and ModelVerdict are not
// in it, so a reply that sets them fails DisallowUnknownFields.
type replyOutput struct {
	Title   string `json:"title,omitempty"`
	Verdict string `json:"verdict,omitempty"`
	Items   []Item `json:"items"`
}

// Validate parses a model reply strictly with the original four features'
// rules: no verdict, every item cites a known id.
func Validate(reply string, known map[string]bool, maxItems int, wantTitle, allowEmpty bool) (*Output, string) {
	return ValidateWith(reply, Rules{Known: known, MaxItems: maxItems, WantTitle: wantTitle, AllowEmpty: allowEmpty})
}

// ValidateWith parses a model reply strictly. The reply must be one JSON
// object {"items":[{"text":"...","cited_ids":["..."]}]} (plus "title" when
// WantTitle, plus "verdict" when Verdicts is set). Unknown fields fail it.
// Cited ids not in Known are removed, and an item left with none is dropped,
// so every statement shown is tied to data the model was given. Text loses
// control characters and links and is cut to length.
//
// It returns nil and a reason when nothing usable is left. With AllowEmpty,
// a reply that lists no items at all is valid and means nothing stood out.
func ValidateWith(reply string, r Rules) (*Output, string) {
	raw, ok := extractObject(reply)
	if !ok {
		return nil, "the reply was not a JSON object"
	}
	var parsed replyOutput
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&parsed); err != nil {
		return nil, "the reply did not match the expected format"
	}
	if dec.More() {
		return nil, "the reply had more than one JSON object"
	}

	out := &Output{Items: []Item{}}
	verdict := strings.TrimSpace(parsed.Verdict)
	switch {
	case r.Verdicts == nil && verdict != "":
		// The struct has a verdict field now, so DisallowUnknownFields no
		// longer catches it for features that do not use one.
		return nil, "the reply had a verdict this feature does not use"
	case r.Verdicts != nil && verdict == "":
		return nil, "the reply had no verdict"
	case r.Verdicts != nil && !slices.Contains(r.Verdicts, verdict):
		return nil, "the reply had an unknown verdict"
	}
	out.Verdict = verdict
	if r.WantTitle {
		out.Title = cleanText(parsed.Title, MaxTitleRunes)
		if out.Title == "" {
			return nil, "the reply had no title"
		}
	}
	maxRunes := r.MaxRunes
	if maxRunes <= 0 {
		maxRunes = MaxItemRunes
	}
	citedAny, citedFact := false, false
	for _, it := range parsed.Items {
		if r.MaxItems > 0 && len(out.Items) >= r.MaxItems {
			break
		}
		text := cleanText(it.Text, maxRunes)
		if text == "" {
			continue
		}
		var ids []string
		fromSubset := false
		for _, id := range it.CitedIDs {
			id = strings.TrimSpace(id)
			if r.Known[id] && !contains(ids, id) {
				ids = append(ids, id)
				fromSubset = fromSubset || r.CiteFrom[id]
			}
		}
		if len(ids) == 0 {
			continue
		}
		citedAny = true
		if r.MustCite && r.CiteFrom != nil && !fromSubset {
			continue
		}
		citedFact = true
		out.Items = append(out.Items, Item{Text: text, CitedIDs: ids})
	}
	if len(out.Items) == 0 {
		if r.AllowEmpty && len(parsed.Items) == 0 {
			return out, ""
		}
		if citedAny && !citedFact {
			return nil, "the reply cited no facts"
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
