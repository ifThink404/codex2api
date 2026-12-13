package proxy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
)

func audioFormatMIME(format string) (string, bool) {
	f := strings.ToLower(strings.TrimSpace(format))
	f = strings.TrimPrefix(f, "audio/")
	switch f {
	case "wav", "wave", "x-wav", "vnd.wave":
		return "audio/wav", true
	case "mp3", "mpeg", "mpga":
		return "audio/mpeg", true
	case "m4a", "mp4", "x-m4a":
		return "audio/mp4", true
	case "webm":
		return "audio/webm", true
	case "ogg", "oga", "opus":
		return "audio/ogg", true
	case "pcm", "s16le", "l16":
		return "audio/pcm", true
	case "flac", "x-flac":
		return "audio/flac", true
	case "aac":
		return "audio/aac", true
	default:
		return "", false
	}
}

func isAudioContentBlockType(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "input_audio", "audio", "audio_url":
		return true
	default:
		return false
	}
}

// isValidBase64Payload checks standard/unpadded base64 without allocating a decoded buffer.
func isValidBase64Payload(payload string) bool {
	n := len(payload)
	if n == 0 {
		return false
	}
	bodyLen := n
	padding := 0
	for i := n - 1; i >= 0 && payload[i] == '='; i-- {
		padding++
		bodyLen--
	}
	if padding > 2 || (padding > 0 && n%4 != 0) {
		return false
	}
	if bodyLen%4 == 1 {
		return false
	}
	for i := 0; i < bodyLen; i++ {
		c := payload[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' {
			continue
		}
		return false
	}
	return true
}

// validateAudioURL accepts inline data:audio/<subtype>;base64,<payload> or https:// URLs
// and returns the canonical audio MIME type for inline data URLs.
func validateAudioURL(rawURL string) (string, error) {
	if rawURL == "" {
		return "", fmt.Errorf("audio_url 不能为空；请使用内联 data:audio/<wav|mpeg|mp4|webm|ogg|pcm>;base64,<payload> 或可访问的 https:// 音频 URL")
	}
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "https://") {
		rest := rawURL[len("https://"):]
		if rest == "" || strings.HasPrefix(rest, "/") || strings.ContainsAny(rest, " \t\r\n") {
			return "", fmt.Errorf("audio_url 的 https:// 地址无效")
		}
		return "", nil
	}
	if !strings.HasPrefix(lower, "data:") {
		return "", fmt.Errorf("audio_url 仅支持 data:audio/<subtype>;base64,<payload> 内联音频或 https:// URL")
	}
	comma := strings.IndexByte(rawURL, ',')
	if comma < 0 {
		return "", fmt.Errorf("audio_url data URI 缺少 ',' 分隔符，正确格式为 data:audio/wav;base64,<payload>")
	}
	header := rawURL[len("data:"):comma]
	payload := rawURL[comma+1:]
	segments := strings.Split(header, ";")
	mime, ok := audioFormatMIME(segments[0])
	if !ok {
		return "", fmt.Errorf("不支持的音频媒体类型 %q；支持 audio/wav、audio/mpeg、audio/mp4、audio/webm、audio/ogg、audio/pcm", segments[0])
	}
	hasBase64 := false
	for _, param := range segments[1:] {
		if strings.EqualFold(strings.TrimSpace(param), "base64") {
			hasBase64 = true
		}
	}
	if !hasBase64 {
		return "", fmt.Errorf("audio_url data URI 必须包含 ;base64, 编码标记")
	}
	if !isValidBase64Payload(payload) {
		return "", fmt.Errorf("audio_url 中的 base64 音频数据为空或包含非法字符")
	}
	return mime, nil
}

func validatePCMAudioFormat(format gjson.Result) error {
	if !format.Exists() || format.Type == gjson.Null {
		return fmt.Errorf("audio/pcm 原始音频需要 format.sample_rate（8000~48000 Hz，mono signed 16-bit LE）")
	}
	if !format.IsObject() {
		return fmt.Errorf("audio/pcm 的 format 必须为对象，例如 {\"type\":\"audio/pcm\",\"sample_rate\":16000}")
	}
	if kind := format.Get("type"); kind.Exists() && kind.Type != gjson.Null {
		mime, ok := audioFormatMIME(kind.String())
		if !ok || mime != "audio/pcm" {
			return fmt.Errorf("audio/pcm 的 format.type 必须为 audio/pcm")
		}
	}
	sr := format.Get("sample_rate")
	if sr.Type != gjson.Number || sr.Num != float64(sr.Int()) || sr.Int() < 8000 || sr.Int() > 48000 {
		return fmt.Errorf("audio/pcm 的 format.sample_rate 必须为 8000~48000 之间的整数")
	}
	return nil
}

func validatePCMAudioSampleRate(sampleRate int) error {
	if sampleRate < 8000 || sampleRate > 48000 {
		return fmt.Errorf("audio/pcm 原始音频需要 sample_rate（8000~48000 Hz，mono signed 16-bit LE），或改用带文件头的 wav 格式")
	}
	return nil
}

// validateSIWCAudioPart validates a native Responses input_audio/audio block without cloning payload bytes.
func validateSIWCAudioPart(part json.RawMessage, validated bool) error {
	if fileID := siwcInputField(part, "file_id", validated); fileID.Type == gjson.String && strings.TrimSpace(fileID.Str) != "" {
		return siwcInvalid("SIWC 音频输入不支持 file_id 引用，请使用内联 audio_url（如 data:audio/wav;base64,...）或可访问的 https:// 音频 URL")
	}
	audioURL := siwcInputField(part, "audio_url", validated)
	var urlStr string
	switch {
	case audioURL.Type == gjson.String:
		urlStr = audioURL.Str
	case audioURL.IsObject():
		if nested := audioURL.Get("url"); nested.Type == gjson.String {
			urlStr = nested.Str
		} else {
			return siwcInvalid("input_audio.audio_url 对象缺少有效的 url 字符串，请使用 audio_url: \"data:audio/wav;base64,...\"")
		}
	default:
		return siwcInvalid("input_audio 缺少有效的 audio_url；请传入 {\"type\":\"input_audio\",\"audio_url\":\"data:audio/<wav|mpeg|mp4|webm|ogg|pcm>;base64,...\"}")
	}
	mime, err := validateAudioURL(urlStr)
	if err != nil {
		return siwcInvalid("SIWC 音频输入无效：" + err.Error())
	}
	if mime == "audio/pcm" {
		if err := validatePCMAudioFormat(siwcInputField(part, "format", validated)); err != nil {
			return siwcInvalid("SIWC 音频输入无效：" + err.Error())
		}
	}
	return nil
}

// adaptSIWCAudioPart validates native Responses audio/video blocks and only rewrites
// non-canonical aliases (audio/audio_url or object audio_url), preserving valid parts byte-for-byte.
func adaptSIWCAudioPart(part json.RawMessage, validated bool) (json.RawMessage, bool, error) {
	kind := siwcInputField(part, "type", validated).String()
	if kind == "input_video" || kind == "video" {
		return nil, false, siwcInvalid("SIWC 暂不支持视频输入")
	}
	if !isAudioContentBlockType(kind) {
		return part, false, nil
	}
	if err := validateSIWCAudioPart(part, validated); err != nil {
		return nil, false, err
	}
	audioURL := siwcInputField(part, "audio_url", validated)
	if kind == "input_audio" && audioURL.Type == gjson.String {
		return part, false, nil
	}
	fields, ok := siwcObjectView(part)
	if !ok {
		return nil, false, siwcInvalid("input_audio 内容块必须为 JSON 对象")
	}
	fields["type"] = json.RawMessage(`"input_audio"`)
	if audioURL.IsObject() {
		encoded, err := json.Marshal(audioURL.Get("url").Str)
		if err != nil {
			return nil, false, err
		}
		fields["audio_url"] = encoded
	}
	return marshalResponseObject(fields), true, nil
}

func parseAudioURLRaw(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", fmt.Errorf("audio_url 不能为空")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", fmt.Errorf("audio_url 必须为字符串")
		}
		return s, nil
	}
	if trimmed[0] == '{' {
		var obj struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil || obj.URL == "" {
			return "", fmt.Errorf("audio_url 对象必须包含非空 url 字段")
		}
		return obj.URL, nil
	}
	return "", fmt.Errorf("audio_url 必须为字符串或 {\"url\":\"...\"} 对象")
}

// buildChatAudioContentPart converts a Chat Completions audio block to Responses input_audio.
func buildChatAudioContentPart(item openAIContentPart) (map[string]any, error) {
	var audioURL string
	var formatRaw json.RawMessage
	if len(item.AudioURL) > 0 && string(item.AudioURL) != "null" {
		u, err := parseAudioURLRaw(item.AudioURL)
		if err != nil {
			return nil, fmt.Errorf("input_audio.audio_url 无效: %w", err)
		}
		audioURL = u
		if item.InputAudio != nil && item.InputAudio.SampleRate != 0 {
			raw, _ := json.Marshal(map[string]any{"type": "audio/pcm", "sample_rate": item.InputAudio.SampleRate})
			formatRaw = raw
		}
	} else if item.InputAudio != nil {
		data := strings.TrimSpace(item.InputAudio.Data)
		if data == "" {
			return nil, fmt.Errorf("input_audio.data 不能为空；请传入 base64 音频数据及 format（wav、mp3、m4a、webm、ogg、pcm）")
		}
		lowerData := strings.ToLower(data)
		if strings.HasPrefix(lowerData, "data:") || strings.HasPrefix(lowerData, "https://") {
			audioURL = data
		} else {
			mime, ok := audioFormatMIME(item.InputAudio.Format)
			if !ok {
				return nil, fmt.Errorf("无法识别的 input_audio.format %q；支持 wav、mp3、m4a/mp4、webm、ogg、pcm（或 audio/<subtype>）", item.InputAudio.Format)
			}
			if !isValidBase64Payload(data) {
				return nil, fmt.Errorf("input_audio.data 不是有效的 base64 音频数据")
			}
			audioURL = "data:" + mime + ";base64," + data
		}
		if item.InputAudio.SampleRate != 0 {
			raw, _ := json.Marshal(map[string]any{"type": "audio/pcm", "sample_rate": item.InputAudio.SampleRate})
			formatRaw = raw
		}
	} else {
		return nil, fmt.Errorf("input_audio 内容块缺少 input_audio.data 或 audio_url 字段")
	}

	mime, err := validateAudioURL(audioURL)
	if err != nil {
		return nil, fmt.Errorf("input_audio 无效: %w", err)
	}
	part := map[string]any{"type": "input_audio", "audio_url": audioURL}
	if mime == "audio/pcm" {
		if len(formatRaw) > 0 {
			if err := validatePCMAudioFormat(gjson.ParseBytes(formatRaw)); err != nil {
				return nil, err
			}
			var formatMap map[string]any
			if json.Unmarshal(formatRaw, &formatMap) == nil {
				part["format"] = formatMap
			}
		} else {
			return nil, fmt.Errorf("audio/pcm 原始音频需要提供 sample_rate（8000~48000 Hz，mono signed 16-bit LE），或改用带文件头的 wav 格式")
		}
	}
	return part, nil
}
