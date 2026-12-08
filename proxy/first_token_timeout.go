package proxy

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

type firstTokenTimeoutGuard struct {
	timeout time.Duration
	cancel  context.CancelFunc
	timer   *time.Timer
	fired   atomic.Bool
	once    sync.Once
}

func newFirstTokenTimeoutGuard(timeout time.Duration, cancel context.CancelFunc) *firstTokenTimeoutGuard {
	if timeout <= 0 || cancel == nil {
		return nil
	}
	guard := &firstTokenTimeoutGuard{
		timeout: timeout,
		cancel:  cancel,
	}
	guard.timer = time.AfterFunc(timeout, func() {
		guard.fired.Store(true)
		cancel()
	})
	return guard
}

func (g *firstTokenTimeoutGuard) Stop() {
	if g == nil {
		return
	}
	g.once.Do(func() {
		if g.timer != nil {
			g.timer.Stop()
		}
	})
}

func (g *firstTokenTimeoutGuard) MarkEvent(eventType string) {
	if g == nil || !isFirstTokenEvent(eventType) {
		return
	}
	g.Stop()
}

func (g *firstTokenTimeoutGuard) MarkPayload(data []byte) {
	if g == nil || !isFirstTokenPayload(data) {
		return
	}
	g.Stop()
}

func (g *firstTokenTimeoutGuard) MarkFirstToken() {
	if g == nil {
		return
	}
	g.Stop()
}

// MarkProgress 在模型结构、推理或内容事件到来时解除首响应看门狗。
// 生命周期及纯元数据不代表模型进展，不能解除超时；宽松首字统计可单独记录
// 这些事件的时间，但不得影响看门狗。结构/推理帧仍保护正常长推理（issue #207）。
func (g *firstTokenTimeoutGuard) MarkProgress(eventType string) {
	if g == nil || isPreContentLifecycleEvent(eventType) || isCodexPreflightSSEEvent(eventType) {
		return
	}
	g.Stop()
}

func (g *firstTokenTimeoutGuard) TimedOut() bool {
	return g != nil && g.fired.Load()
}

func firstTokenTimeoutOutcome(timeout time.Duration) streamOutcome {
	return streamOutcome{
		logStatusCode:  logStatusUpstreamStreamBreak,
		failureKind:    "timeout",
		failureMessage: fmt.Sprintf("上游首字超时：%s 内未收到首个响应事件", timeout.Round(time.Millisecond)),
		penalize:       true,
	}
}

func firstTokenTimeoutError(timeout time.Duration) error {
	return ErrUpstreamTimeout(fmt.Errorf("first token timeout after %s", timeout.Round(time.Millisecond)))
}

// firstTokenTimeoutForRequest 返回本轮请求应使用的首字超时。上下文压缩轮
// （请求体含 compaction_trigger）豁免看门狗：压缩需要先读入整段历史上下文
// 才吐出首个 compaction 输出项，首帧天然可能超过用户配置的较短阈值（如 30s），
// 而这一轮的 encrypted_content 绑定原账号，超时换号重试大概率继续失败并耗尽
// attempt，导致会话彻底废掉（issue #381）。故对压缩轮返回 0（关闭看门狗），
// 让其思考时间不受限；异常挂死仍由客户端自身超时兜底。
func firstTokenTimeoutForRequest(base time.Duration, isCompactionTrigger bool) time.Duration {
	if isCompactionTrigger {
		return 0
	}
	return base
}
