// Package compliancemap maps OpenSCAP results onto compliance frameworks
// (CMMC 2.0, NIST SP 800-171 Rev 2, NIST SP 800-53 Rev 5 and the FedRAMP Rev 5
// baselines) without changing the agent or the stored results.
//
// SCAP Security Guide rules carry XCCDF <reference href=...> elements naming the
// 800-53 and 800-171 controls they test. The server already holds the SSG
// datastreams on disk, so Index derives a rule_ref -> controls map from them once
// per process; that content only changes with the image. The framework
// catalogs themselves are public-domain reference data embedded from data/,
// regenerated with `go generate` (see gen/).
//
// Nothing here ever claims a system is compliant. A control is failing,
// needs review, has passing automated checks, was not assessed, or has no
// automated check at all; passing checks are evidence, not certification.
package compliancemap

//go:generate go run ./gen -out data
