package security

import (
	"encoding/binary"
	"testing"
)

func capBlob(magic uint32, permLo, inhLo, permHi, inhHi uint32, rootID *uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, magic)
	for _, v := range []uint32{permLo, inhLo, permHi, inhHi} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	if rootID != nil {
		b = binary.LittleEndian.AppendUint32(b, *rootID)
	}
	return b
}

func TestDecodeFileCapsV2(t *testing.T) {
	got := decodeFileCaps(capBlob(0x02000001, 1<<13, 0, 0, 0, nil))
	if got != "cap_net_raw+ep" {
		t.Fatalf("got %q", got)
	}
	if got := decodeFileCaps(capBlob(0x02000000, 1<<10|1<<12, 0, 0, 0, nil)); got != "cap_net_bind_service,cap_net_admin+p" {
		t.Fatalf("no effective flag: %q", got)
	}
}

func TestDecodeFileCapsV3(t *testing.T) {
	root := uint32(100000)
	got := decodeFileCaps(capBlob(0x03000000, 1<<7, 1<<10, 1<<6, 0, &root))
	if got != "cap_setuid,cap_net_bind_service,cap_perfmon+ip" {
		t.Fatalf("got %q", got)
	}
	if got := decodeFileCaps(capBlob(0x03000001, 0, 0, 1<<20, 0, &root)); got != "cap_unknown+ep" {
		t.Fatalf("unknown bit: %q", got)
	}
}

func TestDecodeFileCapsGarbage(t *testing.T) {
	root := uint32(0)
	for name, b := range map[string][]byte{
		"empty":        nil,
		"short":        {1, 2, 3},
		"v1":           capBlob(0x01000001, 1, 0, 0, 0, nil)[:12],
		"bad version":  capBlob(0x07000001, 1, 0, 0, 0, nil),
		"v2 too long":  capBlob(0x02000001, 1, 0, 0, 0, &root),
		"v3 too short": capBlob(0x03000001, 1, 0, 0, 0, nil),
		"no caps":      capBlob(0x02000001, 0, 0, 0, 0, nil),
	} {
		if got := decodeFileCaps(b); got != "" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}
