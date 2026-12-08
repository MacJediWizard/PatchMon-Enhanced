package compliancemap

import (
	"regexp"
	"strconv"
	"strings"
)

// Source identifies which reference standard an XCCDF <reference> names.
type Source string

const (
	SourceNIST80053  Source = "nist_800_53"
	SourceNIST800171 Source = "nist_800_171"
	// SourceNIST800171R3 is only ever a reference's source: its ids are
	// translated to Rev 2 and indexed under SourceNIST800171.
	SourceNIST800171R3 Source = "nist_800_171_r3"
	SourcePCIDSS4      Source = "pcidss_v4"
	SourcePCIDSS321    Source = "pcidss_v3_2_1"
	SourceCISControls  Source = "cis_controls"
)

// ClassifyHref maps a reference href to its Source. SSG names the standard only
// through the href, e.g.
// http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r4.pdf.
func ClassifyHref(href string) (Source, bool) {
	switch {
	case strings.Contains(href, "800-171r3"):
		// Rev 3 renumbered every requirement (03.01.01). normalizeRef translates
		// them to the Rev 2 ids CMMC 2.0 is defined against.
		return SourceNIST800171R3, true
	case strings.Contains(href, "800-171"):
		return SourceNIST800171, true
	case strings.Contains(href, "800-53"):
		return SourceNIST80053, true
	case strings.Contains(href, "PCI-DSS-v4"):
		return SourcePCIDSS4, true
	case strings.Contains(href, "PCI_DSS_v3-2-1"):
		return SourcePCIDSS321, true
	case strings.Contains(href, "cisecurity.org/controls"):
		return SourceCISControls, true
	}
	return "", false
}

// nist80053Re matches an 800-53 reference as SSG writes it: a family, a number,
// then any run of parenthesised parts, e.g. IA-5(1)(d), CM-6(a), AC-2.
var nist80053Re = regexp.MustCompile(`^([A-Za-z]{2})-(\d{1,3})((?:\([0-9A-Za-z]{1,4}\))*)$`)

var partRe = regexp.MustCompile(`\(([0-9A-Za-z]{1,4})\)`)

// Normalize80053 reduces an 800-53 reference to the control or enhancement it
// names: IA-5(1)(d) -> IA-5(1), IA-5(f) -> IA-5, CM-6(a) -> CM-6. A
// parenthesised number directly after the base is an enhancement and is kept;
// a letter is a statement part and is dropped, along with everything after it.
func Normalize80053(raw string) (string, bool) {
	m := nist80053Re.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return "", false
	}
	n, err := strconv.Atoi(m[2])
	if err != nil || n == 0 {
		return "", false
	}
	id := strings.ToUpper(m[1]) + "-" + strconv.Itoa(n)
	if parts := partRe.FindAllStringSubmatch(m[3], 1); len(parts) == 1 {
		if e, err := strconv.Atoi(parts[0][1]); err == nil && e > 0 {
			id += "(" + strconv.Itoa(e) + ")"
		}
	}
	return id, true
}

var nist800171Re = regexp.MustCompile(`^3\.(\d{1,2})\.(\d{1,2})$`)

// Normalize800171 accepts a Rev 2 requirement id such as 3.5.6.
func Normalize800171(raw string) (string, bool) {
	m := nist800171Re.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return "", false
	}
	g, _ := strconv.Atoi(m[1])
	r, _ := strconv.Atoi(m[2])
	if g == 0 || r == 0 {
		return "", false
	}
	return "3." + strconv.Itoa(g) + "." + strconv.Itoa(r), true
}

var nist800171r3Re = regexp.MustCompile(`^03\.(\d{2})\.(\d{2})$`)

// Rev3To800171R2 maps a Rev 3 requirement id such as 03.05.07 to the Rev 2
// requirement it directly succeeds, 3.5.7. It fails for requirements new in
// Rev 3 and for Rev 3 slots NIST withdrew: a Rev 2 requirement folded into a
// broader Rev 3 one gets no checks from it, so coverage is understated rather
// than overstated.
func Rev3To800171R2(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if !nist800171r3Re.MatchString(s) {
		return "", false
	}
	r2, ok := loadCatalog().r3ToR2[s]
	return r2, ok
}

// normalizeRef normalises a reference's text for its source. The PCI and CIS
// sources are indexed verbatim so they can back ID-only frameworks later; their
// catalog text is copyrighted and is not shipped.
func normalizeRef(src Source, raw string) (string, bool) {
	switch src {
	case SourceNIST80053:
		id, ok := Normalize80053(raw)
		if !ok {
			return "", false
		}
		return ResolveRev5(id)
	case SourceNIST800171:
		return Normalize800171(raw)
	case SourceNIST800171R3:
		return Rev3To800171R2(raw)
	default:
		s := strings.TrimSpace(raw)
		if s == "" || len(s) > 32 {
			return "", false
		}
		return s, true
	}
}
