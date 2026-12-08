//go:build !linux

package cache

import "errors"

func redisCgroupV2(string) bool { return false }
func changeRedisCgroupLimit(string, string, string, string) error {
	return errors.New("后台 I/O 控制需要 Linux cgroup v2")
}
