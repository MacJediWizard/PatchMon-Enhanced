// Command gen regenerates the reference data under compliancemap/data from its
// public-domain sources. It is a development tool, run with `go generate` from
// the compliancemap package; the output is committed and nothing fetches these
// sources at runtime.
//
// Sources (all works of the US Government, public domain under 17 USC 105, and
// additionally CC0 1.0 where the repository says so):
//   - NIST SP 800-53 Rev 5 catalog: usnistgov/oscal-content (CC0).
//   - FedRAMP Rev 5 Low/Moderate/High baseline profiles: the GSA
//     fedramp-automation content (CC0). GSA/fedramp-automation is no longer
//     published, so this reads a public mirror of it; override with
//     -fedramp-base if a canonical location returns.
//   - NIST SP 800-171 Rev 2 requirements: NIST's Cybersecurity and Privacy
//     Reference Tool (CPRT) export. oscal-content only carries Rev 3.
//   - NIST SP 800-171 Rev 2 to Rev 3 change analysis workbook, for the Rev 3
//     requirement -> Rev 2 requirement successor map (see r3map.go).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	nist53URL   = "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"
	fedrampBase = "https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/main/dist/content/rev5/baselines/json/"
	nist171URL  = "https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/sp_800_171_2_0_0/export/json?element=all"
)

// family800171 maps an 800-171 Rev 2 requirement group to the family
// abbreviation CMMC 2.0 uses in its practice ids.
var family800171 = map[string]string{
	"3.1": "AC", "3.2": "AT", "3.3": "AU", "3.4": "CM", "3.5": "IA", "3.6": "IR", "3.7": "MA",
	"3.8": "MP", "3.9": "PS", "3.10": "PE", "3.11": "RA", "3.12": "CA", "3.13": "SC", "3.14": "SI",
}

func main() {
	out := flag.String("out", "data", "output directory")
	fedramp := flag.String("fedramp-base", fedrampBase, "base URL of the FedRAMP rev5 baseline profiles")
	flag.Parse()

	client := &http.Client{Timeout: 2 * time.Minute}
	if err := run(client, *out, *fedramp); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func run(client *http.Client, out, fedramp string) error {
	catalog, err := gen80053(client)
	if err != nil {
		return fmt.Errorf("800-53: %w", err)
	}
	if err := writeJSON(filepath.Join(out, "nist_800_53_r5.json"), catalog); err != nil {
		return err
	}
	baselines, err := genFedRAMP(client, fedramp)
	if err != nil {
		return fmt.Errorf("fedramp: %w", err)
	}
	if err := writeJSON(filepath.Join(out, "fedramp_rev5_baselines.json"), baselines); err != nil {
		return err
	}
	reqs, err := gen800171(client)
	if err != nil {
		return fmt.Errorf("800-171: %w", err)
	}
	if err := writeJSON(filepath.Join(out, "nist_800_171_r2.json"), reqs); err != nil {
		return err
	}
	r3, err := genR3ToR2(client, reqs)
	if err != nil {
		return fmt.Errorf("800-171 r3 to r2: %w", err)
	}
	return writeJSON(filepath.Join(out, "nist_800_171_r3_to_r2.json"), r3)
}

func fetch(client *http.Client, url string, into any) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(into)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// oscalIDRe matches an OSCAL control id: "ac-2" or "ac-2.1".
var oscalIDRe = regexp.MustCompile(`^([a-z]{2})-(\d{1,3})(?:\.(\d{1,3}))?$`)

// displayID turns an OSCAL id into the form SSG and auditors write: ac-2.1 -> AC-2(1).
func displayID(oscal string) (string, bool) {
	m := oscalIDRe.FindStringSubmatch(oscal)
	if m == nil {
		return "", false
	}
	id := strings.ToUpper(m[1]) + "-" + trimZeros(m[2])
	if m[3] != "" {
		id += "(" + trimZeros(m[3]) + ")"
	}
	return id, true
}

func trimZeros(s string) string {
	n, err := strconv.Atoi(s)
	if err != nil {
		return s
	}
	return strconv.Itoa(n)
}

type oscalControl struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Props []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"props"`
	Links []struct {
		Href string `json:"href"`
		Rel  string `json:"rel"`
	} `json:"links"`
	Controls []oscalControl `json:"controls"`
}

type control80053 struct {
	ID         string `json:"id"`
	Family     string `json:"family"`
	FamilyName string `json:"family_name"`
	Title      string `json:"title"`
	Withdrawn  bool   `json:"withdrawn"`
	MovedTo    string `json:"moved_to"`
}

func gen80053(client *http.Client) ([]control80053, error) {
	var doc struct {
		Catalog struct {
			Groups []struct {
				ID       string         `json:"id"`
				Title    string         `json:"title"`
				Controls []oscalControl `json:"controls"`
			} `json:"groups"`
		} `json:"catalog"`
	}
	if err := fetch(client, nist53URL, &doc); err != nil {
		return nil, err
	}
	var out []control80053
	var walk func(c oscalControl, fam, famName string) error
	walk = func(c oscalControl, fam, famName string) error {
		id, ok := displayID(c.ID)
		if !ok {
			return fmt.Errorf("unexpected control id %q", c.ID)
		}
		e := control80053{ID: id, Family: fam, FamilyName: famName, Title: strings.TrimSpace(c.Title)}
		for _, p := range c.Props {
			if p.Name == "status" && p.Value == "withdrawn" {
				e.Withdrawn = true
			}
		}
		for _, l := range c.Links {
			if l.Rel != "moved-to" {
				continue
			}
			// Only a move to another control counts; a move into a statement
			// part or a family is a merge, which the loader treats as dropped.
			if to, ok := displayID(strings.TrimPrefix(l.Href, "#")); ok {
				e.MovedTo = to
			}
		}
		out = append(out, e)
		for _, sub := range c.Controls {
			if err := walk(sub, fam, famName); err != nil {
				return err
			}
		}
		return nil
	}
	for _, g := range doc.Catalog.Groups {
		fam := strings.ToUpper(g.ID)
		for _, c := range g.Controls {
			if err := walk(c, fam, strings.TrimSpace(g.Title)); err != nil {
				return nil, err
			}
		}
	}
	if len(out) < 1000 {
		return nil, fmt.Errorf("only %d controls parsed", len(out))
	}
	return out, nil
}

type baselines struct {
	Source   string   `json:"source"`
	Version  string   `json:"version"`
	Low      []string `json:"low"`
	Moderate []string `json:"moderate"`
	High     []string `json:"high"`
}

func genFedRAMP(client *http.Client, base string) (*baselines, error) {
	out := &baselines{Source: "FedRAMP Rev 5 baselines (GSA fedramp-automation, CC0)"}
	for _, level := range []string{"LOW", "MODERATE", "HIGH"} {
		var doc struct {
			Profile struct {
				Metadata struct {
					Version string `json:"version"`
				} `json:"metadata"`
				Imports []struct {
					IncludeControls []struct {
						WithIDs []string `json:"with-ids"`
					} `json:"include-controls"`
				} `json:"imports"`
			} `json:"profile"`
		}
		if err := fetch(client, base+"FedRAMP_rev5_"+level+"-baseline_profile.json", &doc); err != nil {
			return nil, err
		}
		out.Version = doc.Profile.Metadata.Version
		var ids []string
		seen := map[string]bool{}
		for _, imp := range doc.Profile.Imports {
			for _, inc := range imp.IncludeControls {
				for _, raw := range inc.WithIDs {
					id, ok := displayID(raw)
					if !ok {
						return nil, fmt.Errorf("%s: unexpected id %q", level, raw)
					}
					if !seen[id] {
						seen[id] = true
						ids = append(ids, id)
					}
				}
			}
		}
		switch level {
		case "LOW":
			out.Low = ids
		case "MODERATE":
			out.Moderate = ids
		default:
			out.High = ids
		}
	}
	return out, nil
}

type requirement800171 struct {
	ID         string `json:"id"`
	Family     string `json:"family"`
	FamilyName string `json:"family_name"`
	Title      string `json:"title"`
	Basic      bool   `json:"basic"`
}

func gen800171(client *http.Client) ([]requirement800171, error) {
	var doc struct {
		Response struct {
			Elements struct {
				Elements []struct {
					Type  string `json:"element_type"`
					ID    string `json:"element_identifier"`
					Title string `json:"title"`
					Text  string `json:"text"`
				} `json:"elements"`
				Relationships []struct {
					Source string `json:"source_element_identifier"`
					Dest   string `json:"dest_element_identifier"`
				} `json:"relationships"`
			} `json:"elements"`
		} `json:"response"`
	}
	if err := fetch(client, nist171URL, &doc); err != nil {
		return nil, err
	}
	basic := map[string]bool{}
	for _, r := range doc.Response.Elements.Relationships {
		if r.Dest == "RT_basic" {
			basic[r.Source] = true
		}
	}
	famNames := map[string]string{}
	for _, e := range doc.Response.Elements.Elements {
		if e.Type == "family" {
			famNames[e.ID] = titleCase(e.Title)
		}
	}
	var out []requirement800171
	for _, e := range doc.Response.Elements.Elements {
		if e.Type != "requirement" {
			continue
		}
		group := e.ID[:strings.LastIndex(e.ID, ".")]
		fam, ok := family800171[group]
		if !ok {
			return nil, fmt.Errorf("requirement %q has no family", e.ID)
		}
		out = append(out, requirement800171{
			ID: e.ID, Family: fam, FamilyName: famNames[group],
			Title: strings.Join(strings.Fields(e.Text), " "), Basic: basic[e.ID],
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return lessDotted(out[i].ID, out[j].ID) })
	if len(out) != 110 {
		return nil, fmt.Errorf("got %d requirements, want 110", len(out))
	}
	return out, nil
}

// titleCase turns CPRT's "SYSTEM AND COMMUNICATIONS PROTECTION" into
// "System and Communications Protection".
func titleCase(s string) string {
	words := strings.Fields(strings.ToLower(s))
	for i, w := range words {
		if i > 0 && w == "and" {
			continue
		}
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}

func lessDotted(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, _ := strconv.Atoi(pa[i])
		nb, _ := strconv.Atoi(pb[i])
		if na != nb {
			return na < nb
		}
	}
	return len(pa) < len(pb)
}
