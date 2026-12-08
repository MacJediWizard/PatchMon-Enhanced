package compliancemap

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/ssgcontent"
)

// ruleIDPrefix is how SSG names every XCCDF rule. rule_ref holds the full id.
const ruleIDPrefix = "xccdf_org.ssgproject.content_rule_"

// maxDepth bounds the decoder's element stack, for the reason given on
// ssgcontent's constant of the same name: the index is built at startup under
// the image's 256MiB GOMEMLIMIT. Real datastreams nest 11 to 14 deep.
const maxDepth = 64

// fileLimit caps the bytes read from one datastream. The largest SSG
// datastreams are tens of megabytes; parsing streams, so this bounds time, not
// memory.
const fileLimit = 512 << 20

// maxRefLen bounds a reference's text. Real ids are a dozen characters.
const maxRefLen = 64

// RuleRefs is what the index knows about one rule.
type RuleRefs struct {
	Title string
	// Controls holds normalised ids per source, sorted and de-duplicated. 800-53
	// ids are already resolved to Rev 5.
	Controls map[Source][]string
}

// IndexStatus reports how far the index has got.
type IndexStatus string

const (
	IndexBuilding    IndexStatus = "building"
	IndexReady       IndexStatus = "ready"
	IndexUnavailable IndexStatus = "unavailable" // no SSG content on disk
	IndexError       IndexStatus = "error"       // content present, none of it parsed
)

// IndexSnapshot describes the index for the API's index block.
type IndexSnapshot struct {
	Status       IndexStatus
	SSGVersion   string
	BuiltAt      *time.Time
	RulesIndexed int
	Files        int
}

// RuleLookup is the part of Index that Rollup needs.
type RuleLookup interface {
	RulesForControl(src Source, control string) []string
	Rule(ruleRef string) (*RuleRefs, bool)
}

// Index maps SSG rule ids to the controls they reference. It is built once, in
// the background, from the datastreams in one directory. Until it is ready its
// lookups return nothing, which Rollup reports as not assessed or no automated
// check rather than as a failure.
type Index struct {
	dir  string
	once sync.Once

	mu        sync.RWMutex
	status    IndexStatus
	version   string
	builtAt   time.Time
	files     int
	rules     map[string]*RuleRefs
	byControl map[Source]map[string][]string
}

// NewIndex returns an index over the SSG datastreams in dir. Call Start to
// build it.
func NewIndex(dir string) *Index {
	return &Index{dir: dir, status: IndexBuilding}
}

// Start builds the index in a goroutine. It never blocks and only builds once.
func (ix *Index) Start(log *slog.Logger) {
	ix.once.Do(func() {
		go ix.build(log)
	})
}

func (ix *Index) build(log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	started := time.Now()
	files := ssgcontent.Files(ix.dir)
	version := ssgcontent.Version(ix.dir)
	rules, err := buildFromFiles(ix.dir, files, log)

	ix.mu.Lock()
	defer ix.mu.Unlock()
	ix.version = version
	ix.files = len(files)
	ix.builtAt = time.Now().UTC()
	switch {
	case len(files) == 0:
		ix.status = IndexUnavailable
		log.Info("compliance framework index: no SSG content", "dir", ix.dir)
		return
	case err != nil:
		ix.status = IndexError
		log.Warn("compliance framework index: no datastream parsed", "dir", ix.dir, "error", err)
		return
	}
	ix.rules = rules
	ix.byControl = invert(rules)
	ix.status = IndexReady
	log.Info("compliance framework index ready",
		"rules", len(rules), "files", len(files), "ssg_version", version, "took", time.Since(started).Round(time.Millisecond))
}

// Snapshot returns the index's current state.
func (ix *Index) Snapshot() IndexSnapshot {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	s := IndexSnapshot{Status: ix.status, SSGVersion: ix.version, RulesIndexed: len(ix.rules), Files: ix.files}
	if !ix.builtAt.IsZero() {
		t := ix.builtAt
		s.BuiltAt = &t
	}
	return s
}

// RulesForControl returns the rule ids that reference control in src, sorted.
// The result is shared and must not be modified.
func (ix *Index) RulesForControl(src Source, control string) []string {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	return ix.byControl[src][control]
}

// Rule returns what the index knows about a rule. It accepts the full XCCDF id
// and, for robustness, the short form without SSG's prefix.
func (ix *Index) Rule(ruleRef string) (*RuleRefs, bool) {
	ix.mu.RLock()
	defer ix.mu.RUnlock()
	if r, ok := ix.rules[ruleRef]; ok {
		return r, true
	}
	if !strings.HasPrefix(ruleRef, ruleIDPrefix) {
		r, ok := ix.rules[ruleIDPrefix+ruleRef]
		return r, ok
	}
	return nil, false
}

func invert(rules map[string]*RuleRefs) map[Source]map[string][]string {
	out := map[Source]map[string][]string{}
	for id, r := range rules {
		for src, controls := range r.Controls {
			m := out[src]
			if m == nil {
				m = map[string][]string{}
				out[src] = m
			}
			for _, c := range controls {
				m[c] = append(m[c], id)
			}
		}
	}
	for _, m := range out {
		for _, ids := range m {
			slices.Sort(ids)
		}
	}
	return out
}

// buildFromFiles parses each datastream and unions the results. NIST references
// in ComplianceAsCode are product-agnostic, so the same rule carries the same
// 800-53 and 800-171 references in every product's datastream and the union is
// exact. A file that fails to parse is skipped; the error is returned only when
// every file failed.
func buildFromFiles(dir string, files []string, log *slog.Logger) (map[string]*RuleRefs, error) {
	merged := map[string]*RuleRefs{}
	var errs []error
	for _, name := range files {
		one := map[string]*RuleRefs{}
		if err := parseFile(filepath.Join(dir, name), one); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			if log != nil {
				log.Warn("compliance framework index: skipping datastream", "file", name, "error", err)
			}
			continue
		}
		mergeRules(merged, one)
	}
	if len(files) > 0 && len(errs) == len(files) {
		return nil, errors.Join(errs...)
	}
	return merged, nil
}

func parseFile(path string, into map[string]*RuleRefs) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := parseDatastream(io.LimitReader(f, fileLimit), into); err != nil {
		return err
	}
	// The lenient decoder accepts almost anything, so a file that yields no
	// rules at all is not a datastream and counts as a failure.
	if len(into) == 0 {
		return errors.New("no XCCDF rules found")
	}
	return nil
}

func mergeRules(dst, src map[string]*RuleRefs) {
	for id, r := range src {
		have, ok := dst[id]
		if !ok {
			dst[id] = r
			continue
		}
		if have.Title == "" {
			have.Title = r.Title
		}
		for s, controls := range r.Controls {
			have.Controls[s] = sortedUnion(have.Controls[s], controls)
		}
	}
}

func sortedUnion(a, b []string) []string {
	out := append(slices.Clone(a), b...)
	slices.Sort(out)
	return slices.Compact(out)
}

// parseDatastream reads every XCCDF Rule's title and <reference href=...>
// children into into. OVAL's <reference source=... ref_id=...> has no href and
// is ignored, as is every reference whose href names a standard we do not map.
func parseDatastream(r io.Reader, into map[string]*RuleRefs) error {
	dec := xml.NewDecoder(r)
	// Benchmark front matter carries XHTML with entities a strict decoder
	// rejects; see ssgcontent.versionFromDatastream.
	dec.Strict = false

	var (
		depth     int
		ruleDepth int // depth of the open Rule element, 0 when none is open
		cur       *RuleRefs
		curID     string
		sets      map[Source]map[string]bool
	)
	closeRule := func() {
		if curID != "" {
			for src, set := range sets {
				ids := make([]string, 0, len(set))
				for id := range set {
					ids = append(ids, id)
				}
				slices.Sort(ids)
				cur.Controls[src] = ids
			}
			mergeRules(into, map[string]*RuleRefs{curID: cur})
		}
		cur, curID, sets, ruleDepth = nil, "", nil, 0
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if ruleDepth != 0 && depth == ruleDepth {
				closeRule()
			}
			depth--
		case xml.StartElement:
			depth++
			if depth > maxDepth {
				return fmt.Errorf("element nesting exceeds %d", maxDepth)
			}
			if !strings.Contains(t.Name.Space, "xccdf") {
				continue
			}
			switch {
			case t.Name.Local == "Rule" && ruleDepth == 0:
				id := attr(t, "id")
				if id == "" {
					continue
				}
				cur = &RuleRefs{Controls: map[Source][]string{}}
				curID, ruleDepth, sets = id, depth, map[Source]map[string]bool{}
			case ruleDepth != 0 && t.Name.Local == "title" && cur.Title == "" && depth == ruleDepth+1:
				text, err := readText(dec, depth)
				if err != nil {
					return err
				}
				depth--
				cur.Title = text
			case ruleDepth != 0 && t.Name.Local == "reference" && depth == ruleDepth+1:
				href := attr(t, "href")
				text, err := readText(dec, depth)
				if err != nil {
					return err
				}
				depth--
				src, ok := ClassifyHref(href)
				if !ok || len(text) > maxRefLen {
					continue
				}
				// SSG writes one id per element, but older content listed several
				// separated by commas.
				// Rev 3 ids are translated to Rev 2 and indexed with them.
				dst := src
				if src == SourceNIST800171R3 {
					dst = SourceNIST800171
				}
				for _, raw := range strings.Split(text, ",") {
					id, ok := normalizeRef(src, raw)
					if !ok {
						continue
					}
					if sets[dst] == nil {
						sets[dst] = map[string]bool{}
					}
					sets[dst][id] = true
				}
			}
		}
	}
}

func attr(t xml.StartElement, local string) string {
	for _, a := range t.Attr {
		if a.Name.Local == local {
			return a.Value
		}
	}
	return ""
}

// readText consumes tokens through the EndElement of the element just opened
// at depth and returns its direct character data, whitespace-collapsed. It
// tokenises by hand rather than calling DecodeElement so that maxDepth still
// bounds whatever is nested inside.
func readText(dec *xml.Decoder, depth int) (string, error) {
	var b strings.Builder
	level := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			level++
			if depth+level > maxDepth {
				return "", fmt.Errorf("element nesting exceeds %d", maxDepth)
			}
		case xml.EndElement:
			if level == 0 {
				return strings.Join(strings.Fields(b.String()), " "), nil
			}
			level--
		case xml.CharData:
			if level == 0 && b.Len() < 4096 {
				b.Write(t)
			}
		}
	}
}
