//go:build freebsd || windows

package security

import (
	"context"
	"time"

	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"

	"patchmon-agent/pkg/models"
)

// gopsutilSystem reads kernel version, uptime, memory and, where the OS has
// one, the load average. A fact that cannot be read is left out.
func gopsutilSystem(withLoad bool) *models.SecuritySystem {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s := &models.SecuritySystem{}
	if v, err := host.KernelVersionWithContext(ctx); err == nil {
		s.Kernel = cleanString(v)
	}
	if v, err := host.UptimeWithContext(ctx); err == nil {
		s.UptimeS = int64(v)
	}
	if withLoad {
		if v, err := load.AvgWithContext(ctx); err == nil {
			s.Load1 = v.Load1
		}
	}
	if v, err := mem.VirtualMemoryWithContext(ctx); err == nil && v.Total > 0 {
		s.MemUsedPct = float64(int(v.UsedPercent*10)) / 10
	}
	return s
}
