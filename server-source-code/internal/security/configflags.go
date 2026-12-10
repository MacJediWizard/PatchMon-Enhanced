package security

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// ConfigFlag is a line in a config diff that PatchMon's own rules think is
// worth a look. It describes the line, not its effect: sshd and sudo apply
// first-match, Match blocks and include order, so one line cannot tell the
// effect. Flags are a hint for people only; they never change severity,
// posture, alerts or Accept.
type ConfigFlag struct {
	Code string `json:"code"`
	Line int    `json:"line"` // index into the diff's lines
	Text string `json:"text"`
}

const maxConfigFlags = 10

// configFlagText is the fixed copy for each flag code.
var configFlagText = map[string]string{
	"ssh_root_login":            "A line allowing root to log in over SSH was added.",
	"ssh_password_auth":         "A line allowing SSH password logins was added.",
	"ssh_empty_passwords":       "A line allowing empty SSH passwords was added.",
	"ssh_kbd_auth":              "A line allowing keyboard-interactive SSH logins was added.",
	"ssh_keys_location":         "A line changing where SSH reads authorized keys was added.",
	"ssh_keys_command":          "A line making SSH run a program to look up keys was added.",
	"ssh_strict_modes_off":      "A line turning off SSH's key file permission checks was added.",
	"ssh_allow_list_removed":    "A line limiting who may log in was removed.",
	"ssh_force_command_removed": "A line forcing a fixed command for some logins was removed.",
	"ssh_forwarding":            "A line turning on SSH tunnelling or port forwarding was added.",
	"ssh_listen_changed":        "The SSH port or listening address lines changed.",
	"sudo_nopasswd_all":         "A line letting someone run any command with sudo without a password was added.",
	"sudo_nopasswd":             "A line letting someone run specific commands with sudo without a password was added.",
	"sudo_full_root":            "A line giving someone full root access was added.",
	"sudo_no_auth":              "A line stopping sudo from asking for passwords was added.",
	"sudo_env_preload":          "A line letting sudo keep the caller's library environment was added.",
	"sudo_logging_removed":      "A sudo logging line was removed.",
	"pam_permit":                "A login check that always succeeds was added.",
	"pam_exec":                  "A login step now runs an outside program.",
	"pam_nullok":                "A line accepting empty passwords was added.",
	"pam_module_removed":        "A password or lockout check line was removed.",
	"pam_module_from_tmp":       "A login module now loads from a temporary folder.",
	"cron_download_exec":        "A scheduled task downloads and runs a script.",
	"cron_tmp_exec":             "A scheduled task runs a program from a temporary folder.",
	"cron_encoded":              "A scheduled task decodes hidden content.",
	"cron_at_reboot":            "A task now runs at every boot.",
	"preload_added":             "A library is now loaded into every program on the host.",
	"unit_tmp_exec":             "The service runs a program from a temporary folder.",
	"unit_download_exec":        "The service downloads and runs a script.",
}

const pamExecAuthtokText = "A login step now runs an outside program, and it receives the password."

// Path kinds.
const (
	KindSSHD    = "sshd"
	KindSudoers = "sudoers"
	KindPAM     = "pam"
	KindCron    = "cron"
	KindPreload = "preload"
	KindUnit    = "unit"
)

// PathKind returns the kind of a diffable file, or "" for anything else.
func PathKind(p string, unit bool) string {
	if unit {
		return KindUnit
	}
	base := path.Base(p)
	dir := path.Dir(p)
	switch {
	case p == "/etc/ssh/sshd_config" || dir == "/etc/ssh/sshd_config.d":
		return KindSSHD
	case base == "sudoers" || strings.HasSuffix(dir, "/sudoers.d") || base == "doas.conf":
		return KindSudoers
	case dir == "/etc/pam.d":
		return KindPAM
	case p == "/etc/crontab" || strings.HasSuffix(dir, "/cron.d") || strings.HasPrefix(p, "/var/spool/cron/") ||
		strings.HasPrefix(p, "/var/cron/tabs/"):
		return KindCron
	case p == "/etc/ld.so.preload":
		return KindPreload
	}
	return ""
}

// SystemCrontab reports whether a cron file has a user field (the sixth).
func SystemCrontab(p string) bool {
	return p == "/etc/crontab" || path.Dir(p) == "/etc/cron.d" || path.Dir(p) == "/usr/local/etc/cron.d"
}

var (
	sudoNopasswdAllRe = regexp.MustCompile(`NOPASSWD\s*:\s*ALL\b`)
	sudoFullRootRe    = regexp.MustCompile(`ALL\s*=\s*\(ALL(\s*:\s*ALL)?\)\s*([A-Z_]+:\s*)*ALL\b`)
	sudoEnvPreloadRe  = regexp.MustCompile(`env_keep.*(LD_PRELOAD|LD_LIBRARY_PATH)`)
	sudoLoggingRe     = regexp.MustCompile(`use_pty|log_output|logfile`)
	pamRemovedRe      = regexp.MustCompile(`pam_(unix|faillock|tally2|deny|pwquality)\.so`)
	downloadExecRe    = regexp.MustCompile(`(?i)\b(curl|wget|fetch)\b.*\|\s*(ba|z|da)?sh\b`)
	encodedRe         = regexp.MustCompile(`base64\s+(-d|--decode)\b`)
	tmpRefRe          = regexp.MustCompile(`(?:^|[^A-Za-z0-9_.])(/tmp|/var/tmp|/dev/shm)(/|\b)`)
	shellSepRe        = regexp.MustCompile(`;|&&|\|\||\|`)
)

// isTmpPath reports whether a word is a program under a temporary folder.
func isTmpPath(w string) bool {
	w = strings.Trim(w, `"'`)
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(w, d) && len(w) > len(d) {
			return true
		}
	}
	return false
}

func isShell(w string) bool {
	switch path.Base(strings.Trim(w, `"'`)) {
	case "sh", "bash", "dash", "zsh", "ksh":
		return true
	}
	return false
}

// cronRunsFromTmp reports whether a cron line runs a program from a
// temporary folder: the command's first word, the first word after a shell
// separator, or a word after sh/bash.
func cronRunsFromTmp(line string, system bool) bool {
	f := strings.Fields(line)
	skip := 5
	if len(f) > 0 && strings.HasPrefix(f[0], "@") {
		skip = 1
	}
	if system {
		skip++
	}
	if len(f) <= skip {
		return false
	}
	cmd := strings.Join(f[skip:], " ")
	for _, seg := range shellSepRe.Split(cmd, -1) {
		w := strings.Fields(seg)
		for i, word := range w {
			if !isTmpPath(word) {
				continue
			}
			if i == 0 || isShell(w[i-1]) {
				return true
			}
		}
	}
	return false
}

// firstTwo returns a config line's first token (lower case) and the next
// one, split on whitespace or "=".
func firstTwo(s string) (string, string) {
	f := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '=' })
	switch len(f) {
	case 0:
		return "", ""
	case 1:
		return strings.ToLower(f[0]), ""
	}
	return strings.ToLower(f[0]), strings.ToLower(f[1])
}

// ConfigFlags returns the lines in a diff that PatchMon's rules flag, at
// most 10, in line order.
func ConfigFlags(p string, unit bool, lines []DiffLine) []ConfigFlag {
	kind := PathKind(p, unit)
	out := []ConfigFlag{}
	seen := map[string]bool{}
	add := func(code string, i int, text string) {
		if len(out) >= maxConfigFlags {
			return
		}
		if text == "" {
			text = configFlagText[code]
		}
		out = append(out, ConfigFlag{Code: code, Line: i, Text: text})
	}
	for i, l := range lines {
		if l.Op != "+" && l.Op != "-" {
			continue
		}
		t := strings.TrimSpace(l.Text)
		if t == "" || strings.HasPrefix(t, "#") || (kind == KindUnit && strings.HasPrefix(t, ";")) {
			continue
		}
		plus := l.Op == "+"
		first, second := firstTwo(t)
		switch kind {
		case KindSSHD:
			switch {
			case plus && first == "permitrootlogin" && second == "yes":
				add("ssh_root_login", i, "")
			case plus && first == "passwordauthentication" && second == "yes":
				add("ssh_password_auth", i, "")
			case plus && first == "permitemptypasswords" && second == "yes":
				add("ssh_empty_passwords", i, "")
			case plus && (first == "kbdinteractiveauthentication" || first == "challengeresponseauthentication") && second == "yes":
				add("ssh_kbd_auth", i, "")
			case plus && first == "authorizedkeysfile":
				add("ssh_keys_location", i, "")
			case plus && first == "authorizedkeyscommand":
				add("ssh_keys_command", i, "")
			case plus && first == "strictmodes" && second == "no":
				add("ssh_strict_modes_off", i, "")
			case !plus && (first == "allowusers" || first == "allowgroups"):
				add("ssh_allow_list_removed", i, "")
			case !plus && first == "forcecommand":
				add("ssh_force_command_removed", i, "")
			case plus && (first == "permittunnel" || first == "gatewayports" || first == "allowtcpforwarding") && second == "yes":
				add("ssh_forwarding", i, "")
			case (first == "port" || first == "listenaddress") && !seen["ssh_listen_changed"]:
				seen["ssh_listen_changed"] = true
				add("ssh_listen_changed", i, "")
			}
		case KindSudoers:
			defaults := first == "defaults" || strings.HasPrefix(first, "defaults:") || strings.HasPrefix(first, "defaults@") ||
				strings.HasPrefix(first, "defaults>") || strings.HasPrefix(first, "defaults!")
			if plus {
				if sudoFullRootRe.MatchString(t) {
					add("sudo_full_root", i, "")
				}
				if sudoNopasswdAllRe.MatchString(t) {
					add("sudo_nopasswd_all", i, "")
				} else if strings.Contains(t, "NOPASSWD") {
					add("sudo_nopasswd", i, "")
				}
				if defaults && strings.Contains(t, "!authenticate") {
					add("sudo_no_auth", i, "")
				}
				if defaults && (sudoEnvPreloadRe.MatchString(t) || strings.Contains(t, "!env_reset")) {
					add("sudo_env_preload", i, "")
				}
			} else if defaults && sudoLoggingRe.MatchString(t) {
				add("sudo_logging_removed", i, "")
			}
		case KindPAM:
			f := strings.Fields(t)
			typ := strings.ToLower(strings.TrimPrefix(f[0], "-"))
			if plus {
				if strings.Contains(t, "pam_permit.so") && (typ == "auth" || typ == "account" || typ == "password") {
					add("pam_permit", i, "")
				}
				if strings.Contains(t, "pam_exec.so") {
					text := ""
					if strings.Contains(t, "expose_authtok") {
						text = pamExecAuthtokText
					}
					add("pam_exec", i, text)
				}
				for _, w := range f {
					if w == "nullok" || w == "nullok_secure" {
						add("pam_nullok", i, "")
						break
					}
				}
				for _, w := range f {
					if isTmpPath(w) {
						add("pam_module_from_tmp", i, "")
						break
					}
				}
			} else if pamRemovedRe.MatchString(t) {
				add("pam_module_removed", i, "")
			}
		case KindCron:
			if !plus {
				continue
			}
			if first == "@reboot" {
				add("cron_at_reboot", i, "")
			}
			if downloadExecRe.MatchString(t) {
				add("cron_download_exec", i, "")
			}
			if cronRunsFromTmp(t, SystemCrontab(p)) {
				add("cron_tmp_exec", i, "")
			}
			if encodedRe.MatchString(t) {
				add("cron_encoded", i, "")
			}
		case KindPreload:
			if plus {
				add("preload_added", i, "")
			}
		case KindUnit:
			if !plus || !strings.HasPrefix(first, "exec") {
				continue
			}
			_, val, _ := strings.Cut(t, "=")
			if tmpRefRe.MatchString(val) {
				add("unit_tmp_exec", i, "")
			}
			if downloadExecRe.MatchString(val) {
				add("unit_download_exec", i, "")
			}
		}
	}
	return out
}

// ConfigFlagCodes returns every flag code, sorted.
func ConfigFlagCodes() []string {
	out := make([]string, 0, len(configFlagText))
	for c := range configFlagText {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
