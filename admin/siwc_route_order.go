package admin

import (
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/security"
	"github.com/gin-gonic/gin"
)

type routeLineView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Enabled   bool   `json:"enabled"`
	Endpoint  string `json:"endpoint,omitempty"`
	Available bool   `json:"available"`
}
type memberRouteView struct {
	database.SIWCRouteMember
	Legacy  string `json:"legacy"`
	Current string `json:"current"`
}

func (h *Handler) readRouteOrder(c *gin.Context) (database.SIWCRouteOrder, bool) {
	o, err := h.db.SIWCRouteOrder(c.Request.Context())
	if err != nil {
		writeInternalError(c, err)
		return o, false
	}
	defaults := auth.DefaultSIWCRouteOrder()
	if o.Revision == 0 {
		o = defaults
	} else {
		// Environment routes added after the first save are offered as
		// disabled; discovering one must not remap existing agents.
		known := map[string]bool{}
		for _, l := range o.Lines {
			known[l.ID] = true
		}
		for _, l := range defaults.Lines {
			if !known[l.ID] {
				l.Enabled = false
				o.Lines = append(o.Lines, l)
			}
		}
	}
	return o, true
}
func (h *Handler) GetAgentRouteOrder(c *gin.Context) {
	o, ok := h.readRouteOrder(c)
	if !ok {
		return
	}
	members, err := h.db.SIWCRouteMembers(c.Request.Context())
	if err != nil {
		writeInternalError(c, err)
		return
	}
	probes, err := h.db.SIWCRouteProbes(c.Request.Context(), o.Revision)
	if err != nil {
		writeInternalError(c, err)
		return
	}
	lines := make([]routeLineView, 0, len(o.Lines))
	var active []string
	for _, l := range o.Lines {
		v := routeLineView{ID: l.ID, Name: l.Name, Enabled: l.Enabled, Available: l.ID == "primary"}
		if l.ID != "primary" {
			r := auth.SIWCDedicatedLine(l)
			if u, err := security.ParseProxyURL(r.URL); err == nil {
				v.Endpoint = u.Scheme + "://" + u.Host
				v.Available = true
			}
		}
		lines = append(lines, v)
		if l.Enabled {
			active = append(active, l.ID)
		}
	}
	items := make([]memberRouteView, 0, len(members))
	var parent int64
	var indices map[string]int
	for _, m := range members {
		if m.AccountID != parent {
			parent = m.AccountID
			indices = nil
			if a := h.store.FindByID(parent); a != nil {
				indices = a.SIWCRouteIndices()
			}
		}
		if indices != nil {
			idx, exists := indices[m.ID]
			if !exists {
				continue
			}
			m.Index = idx
		}
		old := auth.LegacySIWCRouteID(m.Index)
		current := old
		if o.Enabled && len(active) > 0 {
			current = active[m.Index%len(active)]
		}
		items = append(items, memberRouteView{m, old, current})
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(200, gin.H{"revision": o.Revision, "enabled": o.Enabled, "lines": lines, "members": items, "probes": probes})
}

var customRouteID = regexp.MustCompile(`^line-[a-zA-Z0-9-]{1,64}$`)

func validateRouteUpdate(o *database.SIWCRouteOrder, old database.SIWCRouteOrder) error {
	if len(o.Lines) == 0 || len(o.Lines) > 128 {
		return errors.New("线路数量应在 1–128 之间")
	}
	previous := make(map[string]database.SIWCRouteLine, len(old.Lines))
	for _, l := range old.Lines {
		previous[l.ID] = l
	}
	seen := map[string]bool{}
	active := 0
	for i := range o.Lines {
		l := &o.Lines[i]
		l.Name = strings.TrimSpace(l.Name)
		if seen[l.ID] || utf8.RuneCountInString(l.Name) > 80 {
			return errors.New("线路编号重复或名称过长")
		}
		seen[l.ID] = true
		switch l.ID {
		case "primary", "secondary", "tertiary":
			if l.URL != "" {
				return errors.New("内置线路地址由服务器配置")
			}
			if o.Enabled && l.Enabled && l.ID != "primary" && !auth.SIWCDedicatedLine(*l).Usable {
				return errors.New("该环境线路尚未配置")
			}
		default:
			if !customRouteID.MatchString(l.ID) || l.Name == "" {
				return errors.New("请提供有效的线路编号及名称")
			}
			inherited := l.URL == ""
			if inherited {
				l.URL = previous[l.ID].URL
			}
			normalized, err := normalizeManagedProxyURL(l.URL)
			if err != nil {
				// Permit disabling or removing an unreadable saved route without
				// discarding encrypted credentials or accepting unvalidated input.
				if !inherited || l.URL == "" || (o.Enabled && l.Enabled) {
					return errors.New("请输入有效的 HTTP 或 SOCKS5 代理地址")
				}
			} else {
				l.URL = normalized
			}
		}
		if l.Enabled {
			active++
		}
	}
	if !seen["primary"] {
		return errors.New("请保留主线，可将其关闭")
	}
	if o.Enabled && active == 0 {
		return errors.New("至少开启一条线路，或关闭智能体代理")
	}
	sort.SliceStable(o.Lines, func(i, j int) bool { return o.Lines[i].Enabled && !o.Lines[j].Enabled })
	return nil
}
func (h *Handler) SaveAgentRouteOrder(c *gin.Context) {
	var next database.SIWCRouteOrder
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 512<<10)
	if c.ShouldBindJSON(&next) != nil {
		writeError(c, 400, "无效的线路配置")
		return
	}
	old, ok := h.readRouteOrder(c)
	if !ok {
		return
	}
	if next.Revision != old.Revision {
		writeError(c, 409, "线路配置已更新，请重新加载")
		return
	}
	if err := validateRouteUpdate(&next, old); err != nil {
		writeError(c, 400, err.Error())
		return
	}
	if err := h.db.SaveSIWCRouteOrder(c.Request.Context(), next); err != nil {
		if errors.Is(err, database.ErrRouteOrderConflict) {
			writeError(c, 409, "线路配置已更新，请重新加载")
		} else {
			writeInternalError(c, err)
		}
		return
	}
	next.Revision++
	if err := h.store.PublishSIWCRouteOrder(next); err != nil {
		writeInternalError(c, err)
		return
	}
	h.invalidateAccountSnapshotCaches()
	c.JSON(200, gin.H{"revision": next.Revision})
}

var directAgentProbe = make(chan struct{}, 1)

func (h *Handler) TestAgentRoute(c *gin.Context) {
	var req struct {
		Revision  int64 `json:"revision"`
		AccountID int64 `json:"account_id"`
	}
	if c.ShouldBindJSON(&req) != nil {
		writeError(c, 400, "无效的测试请求")
		return
	}
	order, ok := h.readRouteOrder(c)
	if !ok {
		return
	}
	if order.Revision != req.Revision {
		writeError(c, 409, "线路配置已更新，请重新加载")
		return
	}
	id := c.Param("line")
	for _, l := range order.Lines {
		if l.ID != id {
			continue
		}
		var address string
		if id == "primary" {
			a := h.store.FindByID(req.AccountID)
			if a == nil {
				writeError(c, 400, "请选择已加载的账号以测试主线")
				return
			}
			var err error
			address, err = h.store.ParentSIWCModelURL(a)
			if err != nil {
				writeError(c, 409, "父账号出口不可用")
				return
			}
		} else {
			r := auth.SIWCDedicatedLine(l)
			if !r.Usable {
				writeError(c, 409, "该线路地址未配置")
				return
			}
			address = r.URL
			req.AccountID = 0
		}
		started := time.Now()
		var result database.ProxyProbeResult
		if address == "" {
			select {
			case directAgentProbe <- struct{}{}:
				defer func() { <-directAgentProbe }()
			default:
				c.Header("Retry-After", "2")
				writeError(c, 429, "已有直连测试进行中")
				return
			}
			result = probeEgressWithTimeout(c.Request.Context(), "", "en", 15*time.Second)
		} else {
			var err error
			result, err = h.testProxyManaged(c.Request.Context(), &database.ProxyRow{URL: address}, true)
			if err != nil {
				writeError(c, 503, "连通性测试暂不可用")
				return
			}
		}
		if result.Error != "" {
			result.Error = "连接或出口查询失败"
		}
		result.CheckedAt = started.UnixMilli()
		p := database.SIWCRouteProbe{AccountID: req.AccountID, ProxyProbeResult: result}
		if err := h.db.SaveSIWCRouteProbe(c.Request.Context(), order.Revision, id, p); err != nil {
			if errors.Is(err, database.ErrRouteOrderConflict) {
				writeError(c, 409, "线路配置或测试结果已更新，请重新加载")
			} else {
				writeInternalError(c, err)
			}
			return
		}
		c.JSON(200, p)
		return
	}
	writeError(c, 404, "线路不存在")
}
