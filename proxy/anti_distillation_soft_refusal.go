package proxy

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/security/antidistill"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

func antiDistillSoftRefusalText(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return antidistill.DefaultSoftRefusalMessage
	}
	return text
}

func antiDistillSoftRefusalIDs() (string, string, int64) {
	raw := strings.ReplaceAll(NewUpstreamSessionUUID(), "-", "")
	if len(raw) > 24 {
		raw = raw[:24]
	}
	return raw, raw, time.Now().Unix()
}

func antiDistillSoftRefusalModel(model string) string {
	model = strings.TrimSpace(model)
	if model == "" {
		return "gpt-5"
	}
	return model
}

func writeAntiDistillSSEHeaders(c *gin.Context) {
	c.Header("Content-Type", "text/event-stream; charset=utf-8")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Status(http.StatusOK)
	c.Writer.WriteHeaderNow()
}

func writeAntiDistillNamedSSE(c *gin.Context, event string, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = c.Writer.WriteString("event: " + event + "\ndata: ")
	_, _ = c.Writer.Write(data)
	_, _ = c.Writer.WriteString("\n\n")
}

func writeAntiDistillDataSSE(c *gin.Context, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = c.Writer.WriteString("data: ")
	_, _ = c.Writer.Write(data)
	_, _ = c.Writer.WriteString("\n\n")
}

func localResponsesObject(respID, msgID, model, status, text string, created int64, includeOutput bool) gin.H {
	output := []gin.H{}
	if includeOutput {
		output = []gin.H{
			{
				"id":     msgID,
				"type":   "message",
				"status": "completed",
				"role":   "assistant",
				"content": []gin.H{
					{
						"type":        "output_text",
						"text":        text,
						"annotations": []any{},
					},
				},
			},
		}
	}
	obj := gin.H{
		"id":                 respID,
		"object":             "response",
		"created_at":         created,
		"status":             status,
		"error":              nil,
		"incomplete_details": nil,
		"model":              model,
		"output":             output,
	}
	if includeOutput {
		obj["output_text"] = text
		obj["usage"] = gin.H{
			"input_tokens":         0,
			"input_tokens_details": gin.H{"cached_tokens": 0},
			"output_tokens":        0,
			"output_tokens_details": gin.H{
				"reasoning_tokens": 0,
			},
			"total_tokens": 0,
		}
	}
	return obj
}

func localResponsesTextEvents(respID, msgID, model, text string, created int64, streamID, incompleteReason string) []struct {
	name    string
	payload gin.H
} {
	inProgressResp := localResponsesObject(respID, msgID, model, "in_progress", "", created, false)
	status := "completed"
	if incompleteReason != "" {
		status = "incomplete"
	}
	terminal := "response." + status
	completedResp := localResponsesObject(respID, msgID, model, status, text, created, true)
	if incompleteReason != "" {
		completedResp["incomplete_details"] = gin.H{"reason": incompleteReason}
	}
	emptyPart := gin.H{"type": "output_text", "text": "", "annotations": []any{}}
	donePart := gin.H{"type": "output_text", "text": text, "annotations": []any{}}
	inProgressItem := gin.H{
		"id":      msgID,
		"type":    "message",
		"status":  "in_progress",
		"role":    "assistant",
		"content": []any{},
	}
	doneItem := gin.H{
		"id":      msgID,
		"type":    "message",
		"status":  "completed",
		"role":    "assistant",
		"content": []gin.H{donePart},
	}

	events := []struct {
		name    string
		payload gin.H
	}{
		{"response.created", gin.H{"type": "response.created", "sequence_number": 0, "response": inProgressResp}},
		{"response.in_progress", gin.H{"type": "response.in_progress", "sequence_number": 1, "response": inProgressResp}},
		{"response.output_item.added", gin.H{"type": "response.output_item.added", "sequence_number": 2, "output_index": 0, "item": inProgressItem}},
		{"response.content_part.added", gin.H{"type": "response.content_part.added", "sequence_number": 3, "item_id": msgID, "output_index": 0, "content_index": 0, "part": emptyPart}},
		{"response.output_text.delta", gin.H{"type": "response.output_text.delta", "sequence_number": 4, "item_id": msgID, "output_index": 0, "content_index": 0, "delta": text}},
		{"response.output_text.done", gin.H{"type": "response.output_text.done", "sequence_number": 5, "item_id": msgID, "output_index": 0, "content_index": 0, "text": text}},
		{"response.content_part.done", gin.H{"type": "response.content_part.done", "sequence_number": 6, "item_id": msgID, "output_index": 0, "content_index": 0, "part": donePart}},
		{"response.output_item.done", gin.H{"type": "response.output_item.done", "sequence_number": 7, "output_index": 0, "item": doneItem}},
		{terminal, gin.H{"type": terminal, "sequence_number": 8, "response": completedResp}},
	}
	if streamID != "" {
		for i := range events {
			events[i].payload["stream_id"] = streamID
		}
	}
	return events
}

func writeAntiDistillOpenAISoftRefusal(c *gin.Context, endpoint, model string, stream bool, text string) {
	text = antiDistillSoftRefusalText(text)
	model = antiDistillSoftRefusalModel(model)
	suffix, _, created := antiDistillSoftRefusalIDs()

	if strings.HasSuffix(strings.TrimRight(endpoint, "/"), "/chat/completions") {
		chatID := "chatcmpl-" + suffix
		if !stream {
			c.JSON(http.StatusOK, gin.H{
				"id":      chatID,
				"object":  "chat.completion",
				"created": created,
				"model":   model,
				"choices": []gin.H{
					{
						"index":         0,
						"message":       gin.H{"role": "assistant", "content": text},
						"logprobs":      nil,
						"finish_reason": "stop",
					},
				},
				"usage": gin.H{
					"prompt_tokens":     0,
					"completion_tokens": 0,
					"total_tokens":      0,
				},
			})
			return
		}
		writeAntiDistillSSEHeaders(c)
		writeAntiDistillDataSSE(c, gin.H{
			"id":      chatID,
			"object":  "chat.completion.chunk",
			"created": created,
			"model":   model,
			"choices": []gin.H{
				{
					"index":         0,
					"delta":         gin.H{"role": "assistant", "content": text},
					"logprobs":      nil,
					"finish_reason": nil,
				},
			},
		})
		writeAntiDistillDataSSE(c, gin.H{
			"id":      chatID,
			"object":  "chat.completion.chunk",
			"created": created,
			"model":   model,
			"choices": []gin.H{
				{
					"index":         0,
					"delta":         gin.H{},
					"logprobs":      nil,
					"finish_reason": "stop",
				},
			},
		})
		_, _ = c.Writer.WriteString("data: [DONE]\n\n")
		c.Writer.Flush()
		return
	}

	respID := "resp_" + suffix
	msgID := "msg_" + suffix
	if !stream {
		c.JSON(http.StatusOK, localResponsesObject(respID, msgID, model, "completed", text, created, true))
		return
	}
	writeAntiDistillSSEHeaders(c)
	for _, ev := range localResponsesTextEvents(respID, msgID, model, text, created, "", "") {
		writeAntiDistillNamedSSE(c, ev.name, ev.payload)
	}
	c.Writer.Flush()
}

func writeAntiDistillAnthropicSoftRefusal(c *gin.Context, model string, stream bool, text string) {
	text = antiDistillSoftRefusalText(text)
	model = antiDistillSoftRefusalModel(model)
	suffix, _, _ := antiDistillSoftRefusalIDs()
	msgID := "msg_" + suffix

	if !stream {
		c.JSON(http.StatusOK, gin.H{
			"id":            msgID,
			"type":          "message",
			"role":          "assistant",
			"model":         model,
			"content":       []gin.H{{"type": "text", "text": text}},
			"stop_reason":   "end_turn",
			"stop_sequence": nil,
			"usage":         gin.H{"input_tokens": 0, "output_tokens": 0},
		})
		return
	}
	writeAntiDistillSSEHeaders(c)
	writeAntiDistillNamedSSE(c, "message_start", gin.H{
		"type": "message_start",
		"message": gin.H{
			"id":            msgID,
			"type":          "message",
			"role":          "assistant",
			"content":       []any{},
			"model":         model,
			"stop_reason":   nil,
			"stop_sequence": nil,
			"usage":         gin.H{"input_tokens": 0, "output_tokens": 0},
		},
	})
	writeAntiDistillNamedSSE(c, "content_block_start", gin.H{
		"type":          "content_block_start",
		"index":         0,
		"content_block": gin.H{"type": "text", "text": ""},
	})
	writeAntiDistillNamedSSE(c, "content_block_delta", gin.H{
		"type":  "content_block_delta",
		"index": 0,
		"delta": gin.H{"type": "text_delta", "text": text},
	})
	writeAntiDistillNamedSSE(c, "content_block_stop", gin.H{
		"type":  "content_block_stop",
		"index": 0,
	})
	writeAntiDistillNamedSSE(c, "message_delta", gin.H{
		"type":  "message_delta",
		"delta": gin.H{"stop_reason": "end_turn", "stop_sequence": nil},
		"usage": gin.H{"output_tokens": 0},
	})
	writeAntiDistillNamedSSE(c, "message_stop", gin.H{
		"type": "message_stop",
	})
	c.Writer.Flush()
}

func writeAntiDistillWebSocketSoftRefusal(c *gin.Context, conn *websocket.Conn, model, text string) error {
	text = antiDistillSoftRefusalText(text)
	model = antiDistillSoftRefusalModel(model)
	suffix, _, created := antiDistillSoftRefusalIDs()
	streamID := ""
	if c != nil {
		streamID = c.GetString("responses_client_stream_id")
	}
	for _, ev := range localResponsesTextEvents("resp_"+suffix, "msg_"+suffix, model, text, created, streamID, "") {
		payload, err := json.Marshal(ev.payload)
		if err != nil {
			return err
		}
		if err := writeResponsesWSMessage(conn, payload); err != nil {
			return err
		}
	}
	return nil
}
