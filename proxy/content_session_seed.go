package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"unsafe"

	"github.com/tidwall/gjson"
)

// deriveContentSessionSeed 从请求体派生稳定的会话种子（参考 sub2api 的
// deriveOpenAIContentSessionSeed）。取 instructions、对话开头的 system/developer
// 前缀和首条 user 消息；model 与 tools 可以逐轮变化，不作为会话标识。首个非
// system/developer 项之后的动态系统消息不参与哈希，避免客户端逐轮注入时间、
// 环境或状态提示时把同一会话错误地漂移到另一个账号。
//
// 用途：客户端未携带任何显式会话标识（Session_id/Conversation_id/
// prompt_cache_key）时，让"同一段对话的多轮请求"收敛到同一个本地账号粘性键，
// 不同开头的对话分开路由；相同开头仍需客户端 ID 才能区分。单 API Key 共用时，从"整个 Key
// 挤一个账号"细化为"每段对话独立粘定一个账号"。该种子只参与本地路由
// （账号粘性 affinityKey），默认隔离模式下不会发往上游。
//
// 返回 "" 表示无法派生（调用方回退到按 API Key 派生）：
//   - 请求带 previous_response_id：不重发历史的续链客户端 input 逐轮变化，
//     内容种子会逐轮漂移导致换号、破坏续链，保持稳定的按 Key 兜底；
//   - 没有可锚定的首条 user 消息：种子质量不足，不如按 Key 兜底可预测。
func deriveContentSessionSeed(body []byte) string {
	return deriveContentSessionSeedWithScope(body, nil)
}

func deriveContentSessionSeedWithScope(body []byte, scope *requestEnvelopeReadScope) string {
	if len(body) == 0 {
		return ""
	}
	// Read only for this synchronous hash; no result or borrowed string escapes.
	view := borrowedJSONString(body)
	indexed := scope != nil && scope.fields != nil && !scope.duplicates && sameSIWCForwardBuffer(scope.body, body)
	field := func(key string) gjson.Result {
		if indexed {
			return sessionContextValue(scope.fields[key])
		}
		return gjson.Get(view, key)
	}
	if field("previous_response_id").String() != "" {
		return ""
	}

	h := sha256.New()
	writeField := func(tag, val string) {
		if val == "" {
			return
		}
		h.Write([]byte(tag))
		h.Write([]byte{0})
		h.Write(unsafe.Slice(unsafe.StringData(val), len(val)))
		h.Write([]byte{0})
	}

	writeField("instructions", field("instructions").String())
	writeContent := func(tag string, content gjson.Result) {
		raw := unsafe.Slice(unsafe.StringData(content.Raw), len(content.Raw))
		if indexed && len(raw) >= 4<<10 && validatedJSONIsCompact(raw) {
			writeField(tag, content.Raw)
			return
		}
		var compact bytes.Buffer
		if json.Compact(&compact, raw) == nil && compact.Len() != 0 {
			h.Write([]byte(tag))
			h.Write([]byte{0})
			h.Write(compact.Bytes())
			h.Write([]byte{0})
		}
	}

	firstUserCaptured := false
	scanItems := func(items gjson.Result) {
		systemPrefixOpen := true
		items.ForEach(func(_, item gjson.Result) bool {
			role := item.Get("role").String()
			switch role {
			case "system", "developer":
				if systemPrefixOpen {
					writeContent("system", item.Get("content"))
				}
			case "user":
				systemPrefixOpen = false
				if !firstUserCaptured {
					writeContent("first_user", item.Get("content"))
					firstUserCaptured = true
				}
			default:
				systemPrefixOpen = false
			}
			return !firstUserCaptured
		})
	}

	// Responses 格式（input 为 string 或数组）优先；回退 Chat Completions 的 messages。
	if input := field("input"); input.Exists() {
		if input.Type == gjson.String {
			if s := input.String(); s != "" {
				writeField("first_user", s)
				firstUserCaptured = true
			}
		} else if input.IsArray() {
			scanItems(input)
		}
	} else if msgs := field("messages"); msgs.IsArray() {
		scanItems(msgs)
	}

	if !firstUserCaptured {
		return ""
	}
	sum := h.Sum(nil)
	return "content-" + hex.EncodeToString(sum[:16])
}
