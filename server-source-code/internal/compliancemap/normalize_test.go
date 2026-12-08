package compliancemap

import "testing"

func TestClassifyHref(t *testing.T) {
	cases := []struct {
		href string
		want Source
		ok   bool
	}{
		{"http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r4.pdf", SourceNIST80053, true},
		{"http://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-171.pdf", SourceNIST800171, true},
		{"https://csrc.nist.gov/pubs/sp/800/171/r3/final/NIST.SP.800-171r3.pdf", SourceNIST800171R3, true},
		{"https://nvlpubs.nist.gov/nistpubs/SpecialPublications/800-171r3/NIST.SP.800-171r3.html", SourceNIST800171R3, true},
		{"https://docs-prv.pcisecuritystandards.org/PCI%20DSS/Standard/PCI-DSS-v4_0.pdf", SourcePCIDSS4, true},
		{"https://www.pcisecuritystandards.org/documents/PCI_DSS_v3-2-1.pdf", SourcePCIDSS321, true},
		{"https://www.cisecurity.org/controls/", SourceCISControls, true},
		{"https://www.cisecurity.org/benchmark/ubuntu_linux/", "", false},
		{"https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.04162018.pdf", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := ClassifyHref(c.href)
		if got != c.want || ok != c.ok {
			t.Errorf("ClassifyHref(%q) = %q, %v; want %q, %v", c.href, got, ok, c.want, c.ok)
		}
	}
}

func TestNormalize80053(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"IA-5(1)(d)", "IA-5(1)", true},
		{"IA-5(f)", "IA-5", true},
		{"CM-6(a)", "CM-6", true},
		{"AC-2", "AC-2", true},
		{"AC-2(1)", "AC-2(1)", true},
		{"ac-02(03)", "AC-2(3)", true},
		{" SC-7(5) ", "SC-7(5)", true},
		{"AC-17(a)(2)", "AC-17", true},
		{"ac-2 (3)", "", false},
		{"AC-0", "", false},
		{"AC2", "", false},
		{"AC-2(", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := Normalize80053(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("Normalize80053(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestNormalize800171(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"3.5.6", "3.5.6", true},
		{"3.13.11", "3.13.11", true},
		{" 3.1.1 ", "3.1.1", true},
		{"3.01.01", "3.1.1", true},
		{"03.05.07", "", false},
		{"3.0.1", "", false},
		{"3.5", "", false},
		{"4.1.1", "", false},
		{"3.5.6.1", "", false},
	}
	for _, c := range cases {
		got, ok := Normalize800171(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("Normalize800171(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestRev3To800171R2(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"03.05.07", "3.5.7", true},
		{" 03.01.01 ", "3.1.1", true},
		{"03.13.11", "3.13.11", true},
		{"03.15.02", "3.12.4", true}, // the system security plan moved family
		{"03.05.06", "", false},      // withdrawn in Rev 3
		{"03.01.14", "", false},      // withdrawn, incorporated into 03.01.12
		{"03.04.10", "", false},      // new in Rev 3
		{"3.5.7", "", false},
		{"03.5.7", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := Rev3To800171R2(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("Rev3To800171R2(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestNormalizeRefResolvesRev4To53Rev5(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"AU-8(1)", "SC-45(1)", true}, // withdrawn, moved to SC-45(1)
		{"AT-3(4)", "AT-2(4)", true},  // withdrawn, moved to AT-2(4)
		{"AC-2(10)", "", false},       // withdrawn, incorporated into AC-2: dropped
		{"ZZ-1", "", false},           // not in the catalog
		{"IA-5(1)(d)", "IA-5(1)", true},
	}
	for _, c := range cases {
		got, ok := normalizeRef(SourceNIST80053, c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("normalizeRef(800-53, %q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}
