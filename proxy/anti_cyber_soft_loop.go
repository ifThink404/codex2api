package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/database"
	"github.com/codex2api/security/anticyber"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/tidwall/gjson"
)

func antiCyberSoftLoopUsage(inputTokens, outputTokens int) gin.H {
	if inputTokens < 0 {
		inputTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	return gin.H{
		"input_tokens":          inputTokens,
		"input_tokens_details":  gin.H{"cached_tokens": 0},
		"output_tokens":         outputTokens,
		"output_tokens_details": gin.H{"reasoning_tokens": 0},
		"total_tokens":          inputTokens + outputTokens,
	}
}

func antiCyberSoftLoopChatUsage(inputTokens, outputTokens int) gin.H {
	if inputTokens < 0 {
		inputTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	return gin.H{
		"prompt_tokens":     inputTokens,
		"completion_tokens": outputTokens,
		"total_tokens":      inputTokens + outputTokens,
	}
}

func antiCyberSoftLoopResponsesObject(respID, msgID, model, status, text string, created int64, inputTokens, outputTokens int, includeOutput bool) gin.H {
	output := []gin.H{}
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
		obj["output"] = []gin.H{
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
		obj["output_text"] = text
		obj["usage"] = antiCyberSoftLoopUsage(inputTokens, outputTokens)
	}
	return obj
}

func waitAntiCyberSoftLoopChunk(ctx context.Context, delay time.Duration) bool {
	if ctx == nil {
		return true
	}
	if err := ctx.Err(); err != nil {
		return false
	}
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func (h *Handler) recordAntiCyberSoftLoopUsage(c *gin.Context, rawBody []byte, endpoint, model string, stream, viaWS bool, started time.Time, firstTokenMs int64, statusCode, inputTokens, outputTokens int, completed bool) {
	model = antiDistillSoftRefusalModel(model)
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	durationMs := time.Since(started).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}
	inbound := endpoint
	if c != nil && c.Request != nil && c.Request.URL != nil && c.Request.URL.Path != "" {
		inbound = c.Request.URL.Path
	}
	logInput := &database.UsageLogInput{
		AccountID:              0,
		LocalAntiCyberResponse: true,
		Endpoint:               endpoint,
		InboundEndpoint:        inbound,
		Model:                  model,
		EffectiveModel:         model,
		PromptTokens:           inputTokens,
		CompletionTokens:       outputTokens,
		TotalTokens:            inputTokens + outputTokens,
		InputTokens:            inputTokens,
		OutputTokens:           outputTokens,
		StatusCode:             statusCode,
		DurationMs:             int(durationMs),
		FirstTokenMs:           int(firstTokenMs),
		Stream:                 stream,
		ViaWebsocket:           viaWS,
		ReasoningEffort:        extractReasoningEffort(rawBody),
		AttemptIndex:           1,
	}
	if !completed {
		logInput.ErrorMessage = "downstream client closed before soft-loop completion"
		if c != nil {
			c.Set(AccessLogStatusContextKey, statusCode)
		}
	}
	if tier := extractServiceTier(rawBody); tier != "" {
		resolved := resolveServiceTier("", tier)
		logInput.ServiceTier = resolved
		logInput.RequestedServiceTier = resolved
		logInput.BillingServiceTier = resolved
	}
	if viaWS {
		h.logRequestUsageRow(c, logInput)
	} else {
		var writeErr error
		if !completed {
			writeErr = context.Canceled
		}
		h.logUsageForRequest(c, logInput, writeErr)
	}
	if completed && statusCode == http.StatusOK && outputTokens > 0 {
		antiCyberEngine().NoteSoftLoopBilledTokens(outputTokens)
	}
}

func runAntiCyberSoftLoopChunks(ctx context.Context, started time.Time, chunks []string, delayMs int, emit func(delta string) error) (completed bool, emittedBytes int, firstTokenMs int64) {
	first := true
	for _, chunk := range chunks {
		if chunk == "" {
			continue
		}
		if !waitAntiCyberSoftLoopChunk(ctx, time.Duration(delayMs)*time.Millisecond) {
			return false, emittedBytes, firstTokenMs
		}
		if err := emit(chunk); err != nil {
			return false, emittedBytes, firstTokenMs
		}
		if first {
			firstTokenMs = time.Since(started).Milliseconds()
			first = false
		}
		emittedBytes += len(chunk)
	}
	return true, emittedBytes, firstTokenMs
}

func buildAntiCyberResponseContent(cfg anticyber.Config, model, endpoint, requestID string) anticyber.SoftLoopContent {
	if cfg.ResponseMode == anticyber.ResponseModeNotice200 {
		return anticyber.BuildNotice200Content()
	}
	return anticyber.BuildSoftLoopContent(cfg.SoftLoopOutputTokens, model, endpoint, requestID)
}

func writeAntiCyberSoftLoopOpenAI(h *Handler, c *gin.Context, rawBody []byte, endpoint, model string, in anticyber.RequestInput, cfg anticyber.Config) {
	started := time.Now()
	model = antiDistillSoftRefusalModel(model)
	stream := gjson.GetBytes(rawBody, "stream").Bool()
	content := buildAntiCyberResponseContent(cfg, model, endpoint, in.RequestID)
	inputTokens := anticyber.EstimateSoftLoopInputTokens(in)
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
						"message":       gin.H{"role": "assistant", "content": content.Text},
						"logprobs":      nil,
						"finish_reason": "stop",
					},
				},
				"usage": antiCyberSoftLoopChatUsage(inputTokens, content.OutputTokens),
			})
			h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, false, false, started, 0, http.StatusOK, inputTokens, content.OutputTokens, true)
			return
		}
		writeAntiDistillSSEHeaders(c)
		sentRole := false
		emit := func(delta string) error {
			roleField := gin.H{"content": delta}
			if !sentRole {
				roleField["role"] = "assistant"
				sentRole = true
			}
			data, err := json.Marshal(gin.H{
				"id":      chatID,
				"object":  "chat.completion.chunk",
				"created": created,
				"model":   model,
				"choices": []gin.H{
					{
						"index":         0,
						"delta":         roleField,
						"logprobs":      nil,
						"finish_reason": nil,
					},
				},
			})
			if err != nil {
				return err
			}
			if _, err := c.Writer.WriteString("data: "); err != nil {
				return err
			}
			if _, err := c.Writer.Write(data); err != nil {
				return err
			}
			if _, err := c.Writer.WriteString("\n\n"); err != nil {
				return err
			}
			c.Writer.Flush()
			return nil
		}
		completed, emittedBytes, firstTokenMs := runAntiCyberSoftLoopChunks(c.Request.Context(), started, content.Chunks, cfg.SoftLoopChunkDelayMs, emit)
		if !completed {
			h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, false, started, firstTokenMs, logStatusClientClosed, inputTokens, anticyber.EstimateTextTokens(content.Text[:emittedBytes]), false)
			return
		}
		usage := antiCyberSoftLoopChatUsage(inputTokens, content.OutputTokens)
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
			"usage": usage,
		})
		if gjson.GetBytes(rawBody, "stream_options.include_usage").Bool() {
			writeAntiDistillDataSSE(c, gin.H{
				"id":      chatID,
				"object":  "chat.completion.chunk",
				"created": created,
				"model":   model,
				"choices": []any{},
				"usage":   usage,
			})
		}
		_, _ = c.Writer.WriteString("data: [DONE]\n\n")
		c.Writer.Flush()
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, false, started, firstTokenMs, http.StatusOK, inputTokens, content.OutputTokens, true)
		return
	}

	respID := "resp_" + suffix
	msgID := "msg_" + suffix
	if !stream {
		c.JSON(http.StatusOK, antiCyberSoftLoopResponsesObject(respID, msgID, model, "completed", content.Text, created, inputTokens, content.OutputTokens, true))
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, false, false, started, 0, http.StatusOK, inputTokens, content.OutputTokens, true)
		return
	}

	writeAntiDistillSSEHeaders(c)
	seq := 0
	writeNamed := func(name string, payload gin.H) error {
		payload["type"] = name
		payload["sequence_number"] = seq
		seq++
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if _, err := c.Writer.WriteString("event: " + name + "\ndata: "); err != nil {
			return err
		}
		if _, err := c.Writer.Write(data); err != nil {
			return err
		}
		if _, err := c.Writer.WriteString("\n\n"); err != nil {
			return err
		}
		c.Writer.Flush()
		return nil
	}
	inProgressResp := antiCyberSoftLoopResponsesObject(respID, msgID, model, "in_progress", "", created, 0, 0, false)
	inProgressItem := gin.H{"id": msgID, "type": "message", "status": "in_progress", "role": "assistant", "content": []any{}}
	emptyPart := gin.H{"type": "output_text", "text": "", "annotations": []any{}}
	if err := writeNamed("response.created", gin.H{"response": inProgressResp}); err != nil {
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, false, started, 0, logStatusClientClosed, inputTokens, 0, false)
		return
	}
	_ = writeNamed("response.in_progress", gin.H{"response": inProgressResp})
	_ = writeNamed("response.output_item.added", gin.H{"output_index": 0, "item": inProgressItem})
	_ = writeNamed("response.content_part.added", gin.H{"item_id": msgID, "output_index": 0, "content_index": 0, "part": emptyPart})
	c.Writer.Flush()

	emit := func(delta string) error {
		return writeNamed("response.output_text.delta", gin.H{"item_id": msgID, "output_index": 0, "content_index": 0, "delta": delta})
	}
	completed, emittedBytes, firstTokenMs := runAntiCyberSoftLoopChunks(c.Request.Context(), started, content.Chunks, cfg.SoftLoopChunkDelayMs, emit)
	if !completed {
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, false, started, firstTokenMs, logStatusClientClosed, inputTokens, anticyber.EstimateTextTokens(content.Text[:emittedBytes]), false)
		return
	}
	donePart := gin.H{"type": "output_text", "text": content.Text, "annotations": []any{}}
	doneItem := gin.H{"id": msgID, "type": "message", "status": "completed", "role": "assistant", "content": []gin.H{donePart}}
	completedResp := antiCyberSoftLoopResponsesObject(respID, msgID, model, "completed", content.Text, created, inputTokens, content.OutputTokens, true)
	_ = writeNamed("response.output_text.done", gin.H{"item_id": msgID, "output_index": 0, "content_index": 0, "text": content.Text})
	_ = writeNamed("response.content_part.done", gin.H{"item_id": msgID, "output_index": 0, "content_index": 0, "part": donePart})
	_ = writeNamed("response.output_item.done", gin.H{"output_index": 0, "item": doneItem})
	_ = writeNamed("response.completed", gin.H{"response": completedResp})
	c.Writer.Flush()
	h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, false, started, firstTokenMs, http.StatusOK, inputTokens, content.OutputTokens, true)
}

func writeAntiCyberSoftLoopAnthropic(h *Handler, c *gin.Context, rawBody []byte, endpoint, model string, in anticyber.RequestInput, cfg anticyber.Config) {
	started := time.Now()
	model = antiDistillSoftRefusalModel(model)
	stream := gjson.GetBytes(rawBody, "stream").Bool()
	content := buildAntiCyberResponseContent(cfg, model, endpoint, in.RequestID)
	inputTokens := anticyber.EstimateSoftLoopInputTokens(in)
	suffix, _, _ := antiDistillSoftRefusalIDs()
	msgID := "msg_" + suffix

	if !stream {
		c.JSON(http.StatusOK, gin.H{
			"id":            msgID,
			"type":          "message",
			"role":          "assistant",
			"model":         model,
			"content":       []gin.H{{"type": "text", "text": content.Text}},
			"stop_reason":   "end_turn",
			"stop_sequence": nil,
			"usage":         gin.H{"input_tokens": inputTokens, "output_tokens": content.OutputTokens},
		})
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, false, false, started, 0, http.StatusOK, inputTokens, content.OutputTokens, true)
		return
	}

	writeAntiDistillSSEHeaders(c)
	writeNamed := func(event string, payload gin.H) error {
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		if _, err := c.Writer.WriteString("event: " + event + "\ndata: "); err != nil {
			return err
		}
		if _, err := c.Writer.Write(data); err != nil {
			return err
		}
		if _, err := c.Writer.WriteString("\n\n"); err != nil {
			return err
		}
		c.Writer.Flush()
		return nil
	}
	if err := writeNamed("message_start", gin.H{
		"type": "message_start",
		"message": gin.H{
			"id":            msgID,
			"type":          "message",
			"role":          "assistant",
			"content":       []any{},
			"model":         model,
			"stop_reason":   nil,
			"stop_sequence": nil,
			"usage":         gin.H{"input_tokens": inputTokens, "output_tokens": 0},
		},
	}); err != nil {
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, false, started, 0, logStatusClientClosed, inputTokens, 0, false)
		return
	}
	_ = writeNamed("content_block_start", gin.H{
		"type":          "content_block_start",
		"index":         0,
		"content_block": gin.H{"type": "text", "text": ""},
	})
	emit := func(delta string) error {
		return writeNamed("content_block_delta", gin.H{
			"type":  "content_block_delta",
			"index": 0,
			"delta": gin.H{"type": "text_delta", "text": delta},
		})
	}
	completed, emittedBytes, firstTokenMs := runAntiCyberSoftLoopChunks(c.Request.Context(), started, content.Chunks, cfg.SoftLoopChunkDelayMs, emit)
	if !completed {
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, false, started, firstTokenMs, logStatusClientClosed, inputTokens, anticyber.EstimateTextTokens(content.Text[:emittedBytes]), false)
		return
	}
	_ = writeNamed("content_block_stop", gin.H{"type": "content_block_stop", "index": 0})
	_ = writeNamed("message_delta", gin.H{
		"type":  "message_delta",
		"delta": gin.H{"stop_reason": "end_turn", "stop_sequence": nil},
		"usage": gin.H{"input_tokens": inputTokens, "output_tokens": content.OutputTokens},
	})
	_ = writeNamed("message_stop", gin.H{"type": "message_stop"})
	c.Writer.Flush()
	h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, false, started, firstTokenMs, http.StatusOK, inputTokens, content.OutputTokens, true)
}

func writeAntiCyberSoftLoopWebSocket(h *Handler, c *gin.Context, conn *websocket.Conn, rawBody []byte, endpoint, model string, in anticyber.RequestInput, cfg anticyber.Config) error {
	started := time.Now()
	model = antiDistillSoftRefusalModel(model)
	content := buildAntiCyberResponseContent(cfg, model, endpoint, in.RequestID)
	inputTokens := anticyber.EstimateSoftLoopInputTokens(in)
	suffix, _, created := antiDistillSoftRefusalIDs()
	respID := "resp_" + suffix
	msgID := "msg_" + suffix
	streamID := ""
	var ctx context.Context
	if c != nil {
		streamID = c.GetString("responses_client_stream_id")
		if c.Request != nil {
			ctx = c.Request.Context()
		}
	}
	seq := 0
	writeNamed := func(name string, payload gin.H) error {
		payload["type"] = name
		payload["sequence_number"] = seq
		seq++
		if streamID != "" {
			payload["stream_id"] = streamID
		}
		data, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		return writeResponsesWSMessage(conn, data)
	}
	inProgressResp := antiCyberSoftLoopResponsesObject(respID, msgID, model, "in_progress", "", created, 0, 0, false)
	inProgressItem := gin.H{"id": msgID, "type": "message", "status": "in_progress", "role": "assistant", "content": []any{}}
	emptyPart := gin.H{"type": "output_text", "text": "", "annotations": []any{}}
	if err := writeNamed("response.created", gin.H{"response": inProgressResp}); err != nil {
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, true, started, 0, logStatusClientClosed, inputTokens, 0, false)
		return err
	}
	_ = writeNamed("response.in_progress", gin.H{"response": inProgressResp})
	_ = writeNamed("response.output_item.added", gin.H{"output_index": 0, "item": inProgressItem})
	_ = writeNamed("response.content_part.added", gin.H{"item_id": msgID, "output_index": 0, "content_index": 0, "part": emptyPart})

	emit := func(delta string) error {
		return writeNamed("response.output_text.delta", gin.H{"item_id": msgID, "output_index": 0, "content_index": 0, "delta": delta})
	}
	completed, emittedBytes, firstTokenMs := runAntiCyberSoftLoopChunks(ctx, started, content.Chunks, cfg.SoftLoopChunkDelayMs, emit)
	if !completed {
		h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, true, started, firstTokenMs, logStatusClientClosed, inputTokens, anticyber.EstimateTextTokens(content.Text[:emittedBytes]), false)
		return errResponsesWSClientGone
	}
	donePart := gin.H{"type": "output_text", "text": content.Text, "annotations": []any{}}
	doneItem := gin.H{"id": msgID, "type": "message", "status": "completed", "role": "assistant", "content": []gin.H{donePart}}
	completedResp := antiCyberSoftLoopResponsesObject(respID, msgID, model, "completed", content.Text, created, inputTokens, content.OutputTokens, true)
	_ = writeNamed("response.output_text.done", gin.H{"item_id": msgID, "output_index": 0, "content_index": 0, "text": content.Text})
	_ = writeNamed("response.content_part.done", gin.H{"item_id": msgID, "output_index": 0, "content_index": 0, "part": donePart})
	_ = writeNamed("response.output_item.done", gin.H{"output_index": 0, "item": doneItem})
	_ = writeNamed("response.completed", gin.H{"response": completedResp})
	h.recordAntiCyberSoftLoopUsage(c, rawBody, endpoint, model, true, true, started, firstTokenMs, http.StatusOK, inputTokens, content.OutputTokens, true)
	return nil
}
