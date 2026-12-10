//go:build linux

package security

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func collectModules(t *testing.T, root string) ModulesData {
	t.Helper()
	res := newProcHost(root, &fakePkgDB{}, nil, "").Collect(context.Background(), KernelModules, Env{Salt: []byte("salt")})
	if res.Status != StatusOK || !res.Hashed {
		t.Fatalf("status %s (%s)", res.Status, res.Reason)
	}
	return res.Data.(ModulesData)
}

func TestKernelModulesLinux(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/modules", "wireguard 98304 0 - Live 0xffffffffc0e00000\nvboxdrv 696320 2 vboxnetadp, Live 0xffffffffc0c00000 (OE)\n", 0o444)
	d := collectModules(t, root)
	if len(d.Modules) != 2 || d.Modules[0] != (Module{Name: "vboxdrv", Taint: "OE"}) || d.Modules[1] != (Module{Name: "wireguard"}) {
		t.Fatalf("modules = %+v", d.Modules)
	}
	if d.Absent != "" || d.Truncated {
		t.Fatalf("data = %+v", d)
	}
}

func TestKernelModulesTaintAndBoot(t *testing.T) {
	root := t.TempDir()
	const bootID = "8d1b5c6e-3f0a-4b8e-9a51-2c7d4e6f8a90"
	write(t, root, "/proc/modules", "x 1 0 - Live 0xffffffffc0000000 (O)\n", 0o444)
	write(t, root, "/proc/sys/kernel/tainted", "12288\n", 0o444)
	write(t, root, "/proc/sys/kernel/random/boot_id", bootID+"\n", 0o444)
	d := collectModules(t, root)
	if d.Tainted == nil || *d.Tainted != 12288 {
		t.Fatalf("tainted = %v", d.Tainted)
	}
	if d.Boot != sha256Hex([]byte(bootID))[:16] {
		t.Fatalf("boot = %q", d.Boot)
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), bootID) || strings.Contains(string(b), "0xffff") {
		t.Fatalf("raw boot id or an address in the JSON: %s", b)
	}
}

func TestKernelModulesAbsent(t *testing.T) {
	d := collectModules(t, t.TempDir())
	if d.Absent != "this kernel has no loadable modules" || d.Modules == nil || len(d.Modules) != 0 {
		t.Fatalf("data = %+v", d)
	}
}

func TestKernelModulesBound(t *testing.T) {
	root := t.TempDir()
	var b strings.Builder
	for i := range maxModules + 5 {
		fmt.Fprintf(&b, "m%05d 16384 0 - Live 0x0\n", i)
	}
	write(t, root, "/proc/modules", b.String(), 0o444)
	d := collectModules(t, root)
	if len(d.Modules) != maxModules || !d.Truncated {
		t.Fatalf("got %d modules, truncated %v", len(d.Modules), d.Truncated)
	}
}
