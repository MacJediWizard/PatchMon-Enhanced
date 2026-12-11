//go:build freebsd

package security

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/shirou/gopsutil/v4/process"
)

func kinfoRecord(t *testing.T, pid, ppid int32, comm string, stat, flag, tdflags int64, sec int64, rssPages int64) []byte {
	t.Helper()
	var k process.KinfoProc
	k.Structsize = int32(binary.Size(k))
	k.Pid, k.Ppid, k.Ruid = pid, ppid, 1001
	for i, c := range []byte(comm) {
		k.Comm[i] = int8(c)
	}
	// Field widths differ between architectures, so set them by reflection.
	v := reflect.ValueOf(&k).Elem()
	setNum(v.FieldByName("Stat"), stat)
	setNum(v.FieldByName("Flag"), flag)
	setNum(v.FieldByName("Tdflags"), tdflags)
	setNum(v.FieldByName("Rssize"), rssPages)
	setNum(v.FieldByName("Numthreads"), int64(pid)+1) // a distinct count per record
	setNum(v.FieldByName("Start").FieldByName("Sec"), sec)
	setNum(v.FieldByName("Start").FieldByName("Usec"), 250000)
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, &k); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func setNum(f reflect.Value, n int64) {
	if f.CanInt() {
		f.SetInt(n)
	} else {
		f.SetUint(uint64(n))
	}
}

func TestParseKinfoProcs(t *testing.T) {
	var buf []byte
	buf = append(buf, kinfoRecord(t, 0, 0, "kernel", 2, pSystem, 0, 100, 0)...)
	buf = append(buf, kinfoRecord(t, 900, 1, "nginx", 2, 0, tdfSintr, 1_700_000_000, 1<<20)...)
	buf = append(buf, kinfoRecord(t, 901, 900, "sh", sSleep, 0, 0, 1_700_000_100, 10)...)
	buf = append(buf, kinfoRecord(t, 902, 1, "gone", sZomb, 0, 0, 1_700_000_200, 0)...)
	ps, err := parseKinfoProcs(buf, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 4 {
		t.Fatalf("%d records", len(ps))
	}
	if !ps[0].kernel() || ps[1].kernel() {
		t.Error("kernel flag")
	}
	n := ps[1]
	if n.pid != 900 || n.ppid != 1 || n.comm != "nginx" || n.uid != 1001 ||
		n.startMS != 1_700_000_000_250 || n.rss != 4096<<20 || n.threads != 901 || n.diskWait() {
		t.Errorf("nginx %+v", n)
	}
	if !ps[2].diskWait() || !ps[3].zombie() {
		t.Errorf("states %+v %+v", ps[2], ps[3])
	}
	if _, err := parseKinfoProcs(buf[:10], 4096); err == nil {
		t.Error("short buffer accepted")
	}
	if ps, err := parseKinfoProcs(nil, 4096); err != nil || len(ps) != 0 {
		t.Error("empty buffer")
	}
}
