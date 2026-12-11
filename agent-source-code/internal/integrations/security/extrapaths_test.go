package security

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestValidExtraPath(t *testing.T) {
	for _, p := range []string{
		"/etc/myapp.conf", "/etc/myapp/*.conf", "/etc/*/app.conf", "/opt/app/config.yml",
		"/srv/site/.env.example", "/usr/local/etc/app.conf", "/var/www/html/wp-config.php",
		"/etc/app/[ab].conf", "/etc/app/conf?.ini",
	} {
		if !validExtraPath(p) {
			t.Errorf("%q rejected", p)
		}
	}
	for _, p := range []string{
		"", "etc/app.conf", "/etc", "/etc/", "/opt", "/etc/../root/.ssh/id_rsa", "/etc/./app",
		"/etc//app", "/etc/app/", "/root/.ssh/authorized_keys", "/home/alice/app.conf",
		"/proc/self/environ", "/sys/kernel/x", "/dev/sda", "/run/secrets/x", "/var/log/syslog",
		"/etc/*/*.conf",               // two glob levels
		"/etc/**/app.conf",            // recursive glob
		"/*/app.conf", "/e*/app.conf", // a glob may not stand for the root folder
		"/etc/app[.conf", // bad pattern
		"/etc/app\n.conf", "/etc/app\x00.conf", `/etc/app\x.conf`,
		"/" + strings.Repeat("a", maxExtraPathLen),
		"/etc/" + strings.Repeat("a", maxExtraPathLen),
		"/var/wwwx/app.conf", "/optional/app.conf",
	} {
		if validExtraPath(p) {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestValidExtraPathsDedupesAndCaps(t *testing.T) {
	in := []string{"/etc/a", "/etc/../x", "/etc/a", "/etc/b"}
	if got := validExtraPaths(in); !reflect.DeepEqual(got, []string{"/etc/a", "/etc/b"}) {
		t.Errorf("%v", got)
	}
	in = nil
	for i := range maxExtraPaths + 10 {
		in = append(in, "/etc/f"+strconv.Itoa(i))
	}
	if got := validExtraPaths(in); len(got) != maxExtraPaths || got[0] != "/etc/f0" {
		t.Errorf("%d paths, first %q", len(got), got[0])
	}
	if got := validExtraPaths(nil); got != nil {
		t.Errorf("%v", got)
	}
}

func TestExtraRealPathOK(t *testing.T) {
	for p, want := range map[string]bool{
		"/etc/app.conf": true, "/opt/x/y": true,
		"/proc/1/environ": false, "/sys/x": false, "/dev/sda": false, "/run/secrets/x": false,
		"/root/x": false, "/etc": false, "/proc": false,
	} {
		if got := extraRealPathOK(p); got != want {
			t.Errorf("%q: %v", p, got)
		}
	}
}
