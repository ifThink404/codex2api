//go:build linux

package cache

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

func redisCgroupV2(path string) bool {
	var stat unix.Statfs_t
	return unix.Statfs(path, &stat) == nil && stat.Type == unix.CGROUP2_SUPER_MAGIC
}

func changeRedisCgroupLimit(path, device, expected, value string) error {
	f, err := os.OpenFile(path, os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return ErrRedisIOLimitConflict
	}
	defer unix.Flock(int(f.Fd()), unix.LOCK_UN)
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if redisWriteLimit(string(raw), device) != expected {
		return ErrRedisIOLimitConflict
	}
	if _, err = fmt.Fprintf(f, "%s wbps=%s\n", device, value); err != nil {
		return err
	}
	return verifyRedisIOLimit(path, device, value)
}
