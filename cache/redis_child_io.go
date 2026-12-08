package cache

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type RedisChildIO struct {
	Available bool   `json:"available"`
	Writable  bool   `json:"writable"`
	Device    string `json:"device,omitempty"`
	RDB       string `json:"rdb,omitempty"`
	AOF       string `json:"aof,omitempty"`
}

var ErrRedisIOLimitConflict = errors.New("Redis 后台写速已变更，请重新加载")

func validRedisIODevice(device string) bool {
	major, minor, ok := strings.Cut(device, ":")
	if !ok {
		return false
	}
	for _, part := range []string{major, minor} {
		v, err := strconv.ParseUint(part, 10, 32)
		if err != nil || strconv.FormatUint(v, 10) != part {
			return false
		}
	}
	return true
}
func redisWriteLimit(raw, device string) string {
	for line := range strings.SplitSeq(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != device {
			continue
		}
		for _, v := range f[1:] {
			if n, ok := strings.CutPrefix(v, "wbps="); ok {
				return n
			}
		}
	}
	return "max"
}

func (p *RedisPersistence) childIOPath(kind string) string {
	if (kind != "rdb" && kind != "aof") || !validRedisIODevice(p.device) || !filepath.IsAbs(p.childRoot) {
		return ""
	}
	return filepath.Join(p.childRoot, kind, "io.max")
}
func (p *RedisPersistence) ChildIO() RedisChildIO {
	info := RedisChildIO{}
	if p.childIOPath("rdb") == "" || !redisCgroupV2(p.childRoot) {
		return info
	}
	if _, err := os.Stat(filepath.Join(p.childRoot, "foreground", "cgroup.procs")); err != nil {
		return info
	}
	writable := p.Managed && p.childIOVerified
	for _, kind := range []string{"rdb", "aof"} {
		path := p.childIOPath(kind)
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil || resolved != filepath.Clean(path) {
			return info
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return info
		}
		if writable {
			f, e := os.OpenFile(path, os.O_WRONLY, 0)
			if e == nil {
				f.Close()
			} else {
				writable = false
			}
		}
		current := redisWriteLimit(string(raw), p.device)
		if kind == "rdb" {
			info.RDB = current
		} else {
			info.AOF = current
		}
	}
	info.Device = p.device
	info.Available = true
	info.Writable = writable
	return info
}

// Accept only two known child leaves on the deployment-selected block device.
// expected is the wbps value read by the operator. "max" lifts this limit.
func (p *RedisPersistence) SetChildIOLimit(kind, expected string, mib *int64) error {
	if !p.ChildIO().Writable {
		return errors.New("部署未授权独立的后台 I/O 控制")
	}
	path := p.childIOPath(kind)
	if path == "" {
		return errors.New("未知的后台任务")
	}
	value := "max"
	if mib != nil {
		if *mib < 1 || *mib > 4096 {
			return errors.New("写速应为 1–4096 MiB/s")
		}
		value = strconv.FormatInt(*mib<<20, 10)
	}
	return changeRedisCgroupLimit(path, p.device, expected, value)
}

func verifyRedisIOLimit(path, dev, want string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if got := redisWriteLimit(string(raw), dev); got != want {
		return fmt.Errorf("写速未生效")
	}
	return nil
}
