//go:build linux || freebsd

package security

import (
	"os"
	"os/user"
	"strconv"
	"sync"
	"syscall"
)

var (
	nameMu     sync.Mutex
	userNames  = map[uint32]string{}
	groupNames = map[uint32]string{}
)

// fileOwner returns "user:group" for a file, falling back to numeric IDs.
func fileOwner(fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return lookupName(userNames, st.Uid, func(id string) string {
		if u, err := user.LookupId(id); err == nil {
			return u.Username
		}
		return id
	}) + ":" + groupName(st.Gid)
}

// groupName returns the group name for a GID, or the number when it has
// none, cached for the agent's lifetime.
func groupName(id uint32) string {
	return lookupName(groupNames, id, func(id string) string {
		if g, err := user.LookupGroupId(id); err == nil {
			return g.Name
		}
		return id
	})
}

func lookupName(cache map[uint32]string, id uint32, resolve func(string) string) string {
	nameMu.Lock()
	defer nameMu.Unlock()
	if n, ok := cache[id]; ok {
		return n
	}
	n := resolve(strconv.FormatUint(uint64(id), 10))
	cache[id] = n
	return n
}
