package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// r3AnalysisURL is NIST's SP 800-171 Rev 2 to Rev 3 change analysis, linked
// from https://csrc.nist.gov/pubs/sp/800/171/r3/final.
const r3AnalysisURL = "https://csrc.nist.gov/files/pubs/sp/800/171/r3/final/docs/sp800-171r2-to-r3-analysis.xlsx"

const r3AnalysisSheet = "Change Analysis 800-171 R2-R3"

var (
	r2IDRe = regexp.MustCompile(`^3\.\d{1,2}\.\d{1,2}$`)
	r3IDRe = regexp.MustCompile(`^03\.\d{2}\.\d{2}$`)
	cellRe = regexp.MustCompile(`^([A-Z]+)\d+$`)
)

// genR3ToR2 maps each Rev 3 requirement to the Rev 2 requirement it directly
// succeeds, using the "Change Analysis" sheet of NIST's transition workbook.
// SSG now writes only Rev 3 ids, while CMMC 2.0 is defined against Rev 2.
//
// A row pairs a Rev 2 requirement with its Rev 3 slot. Rows NIST marks as
// withdrawn are left out even when the Rev 3 catalog says the requirement was
// incorporated into another one: that requirement now covers more than the
// withdrawn Rev 2 one, so its checks are not evidence for it. Those Rev 2
// requirements report no automated check, which understates rather than
// overstates coverage.
func genR3ToR2(client *http.Client, r2 []requirement800171) (map[string]string, error) {
	raw, err := fetchBytes(client, r3AnalysisURL)
	if err != nil {
		return nil, err
	}
	rows, err := xlsxRows(raw, r3AnalysisSheet)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, r := range r2 {
		known[r.ID] = true
	}

	var colR2, colR3, colWD string
	out := map[string]string{}
	for _, row := range rows {
		if colR2 == "" {
			for col, v := range row {
				switch v {
				case "SP 800-171 R2 Identifier":
					colR2 = col
				case "SP 800-171 R3 Identifier":
					colR3 = col
				case "Withdrawn Requirement":
					colWD = col
				}
			}
			if colR2 != "" && (colR3 == "" || colWD == "") {
				return nil, fmt.Errorf("header row is missing columns: %v", row)
			}
			continue
		}
		r2ID, r3ID := row[colR2], row[colR3]
		if !r2IDRe.MatchString(r2ID) || !r3IDRe.MatchString(r3ID) || row[colWD] != "" {
			continue
		}
		// The workbook carries one stray Rev 2 id (3.11.4, a withdrawn row);
		// only real Rev 2 requirements count.
		if !known[r2ID] {
			return nil, fmt.Errorf("row %s -> %s names no Rev 2 requirement", r2ID, r3ID)
		}
		if prev, dup := out[r3ID]; dup && prev != r2ID {
			return nil, fmt.Errorf("%s succeeds both %s and %s", r3ID, prev, r2ID)
		}
		out[r3ID] = r2ID
	}
	if colR2 == "" {
		return nil, fmt.Errorf("no header row in %q", r3AnalysisSheet)
	}
	// Rev 3 has 97 requirements, 19 of them new.
	if len(out) != 78 {
		return nil, fmt.Errorf("got %d direct successors, want 78", len(out))
	}
	return out, nil
}

func fetchBytes(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// xlsxRows returns one sheet's rows as column letter -> trimmed text. It reads
// the workbook's XML directly; nothing beyond shared strings and plain values
// is needed for NIST's tables.
func xlsxRows(raw []byte, sheet string) ([]map[string]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	read := func(name string, into any) error {
		f, err := zr.Open(name)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		return xml.NewDecoder(io.LimitReader(f, 64<<20)).Decode(into)
	}

	var wb struct {
		Sheets []struct {
			Name string `xml:"name,attr"`
			RID  string `xml:"http://schemas.openxmlformats.org/officeDocument/2006/relationships id,attr"`
		} `xml:"sheets>sheet"`
	}
	if err := read("xl/workbook.xml", &wb); err != nil {
		return nil, err
	}
	var rels struct {
		Rels []struct {
			ID     string `xml:"Id,attr"`
			Target string `xml:"Target,attr"`
		} `xml:"Relationship"`
	}
	if err := read("xl/_rels/workbook.xml.rels", &rels); err != nil {
		return nil, err
	}
	path := ""
	for _, s := range wb.Sheets {
		if s.Name != sheet {
			continue
		}
		for _, r := range rels.Rels {
			if r.ID == s.RID {
				path = "xl/" + strings.TrimPrefix(strings.TrimPrefix(r.Target, "/"), "xl/")
			}
		}
	}
	if path == "" {
		return nil, fmt.Errorf("sheet %q not found", sheet)
	}

	type richText struct {
		T []string `xml:"t"`
		R []struct {
			T string `xml:"t"`
		} `xml:"r"`
	}
	text := func(rt richText) string {
		var b strings.Builder
		for _, t := range rt.T {
			b.WriteString(t)
		}
		for _, r := range rt.R {
			b.WriteString(r.T)
		}
		return strings.Join(strings.Fields(b.String()), " ")
	}
	var sst struct {
		SI []richText `xml:"si"`
	}
	if err := read("xl/sharedStrings.xml", &sst); err != nil {
		return nil, err
	}
	var ws struct {
		Rows []struct {
			Cells []struct {
				Ref    string    `xml:"r,attr"`
				Type   string    `xml:"t,attr"`
				Value  string    `xml:"v"`
				Inline *richText `xml:"is"`
			} `xml:"c"`
		} `xml:"sheetData>row"`
	}
	if err := read(path, &ws); err != nil {
		return nil, err
	}
	out := make([]map[string]string, 0, len(ws.Rows))
	for _, r := range ws.Rows {
		row := map[string]string{}
		for _, c := range r.Cells {
			m := cellRe.FindStringSubmatch(c.Ref)
			if m == nil {
				return nil, fmt.Errorf("unexpected cell reference %q", c.Ref)
			}
			v := strings.TrimSpace(c.Value)
			switch {
			case c.Type == "s":
				i, err := strconv.Atoi(v)
				if err != nil || i < 0 || i >= len(sst.SI) {
					return nil, fmt.Errorf("cell %s: bad shared string %q", c.Ref, v)
				}
				v = text(sst.SI[i])
			case c.Inline != nil:
				v = text(*c.Inline)
			}
			if v != "" {
				row[m[1]] = v
			}
		}
		out = append(out, row)
	}
	return out, nil
}
