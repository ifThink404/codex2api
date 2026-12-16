package proxy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/codex2api/internal/jsonview"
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

func isVideoContentBlockType(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "input_video", "video", "video_url":
		return true
	default:
		return false
	}
}

func videoFormatMIME(format string) (string, bool) {
	switch strings.TrimPrefix(strings.ToLower(strings.TrimSpace(format)), "video/") {
	case "mp4", "m4v", "x-m4v":
		return "video/mp4", true
	case "webm":
		return "video/webm", true
	case "mov", "quicktime":
		return "video/quicktime", true
	case "mpeg", "mpg":
		return "video/mpeg", true
	case "mkv", "x-matroska":
		return "video/x-matroska", true
	case "ogg", "ogv":
		return "video/ogg", true
	case "avi", "x-msvideo":
		return "video/x-msvideo", true
	case "3gp", "3gpp":
		return "video/3gpp", true
	default:
		return "", false
	}
}

// Payload bytes are case-sensitive. Only the short metadata prefix needs
// case folding. Validate the entire alphabet and padding without decoding or
// allocating a buffer as large as the attachment.
var invalidMediaByte = func() [256]byte {
	var invalid [256]byte
	for i := range invalid {
		invalid[i] = 1
	}
	for _, c := range "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/" {
		invalid[c] = 0
	}
	return invalid
}()

func isValidBase64Payload(s string) bool {
	n := len(s)
	if n == 0 {
		return false
	}
	if s[n-1] == '=' {
		if n%4 != 0 {
			return false
		}
		n--
		if s[n-1] == '=' {
			n--
		}
	}
	if n%4 == 1 {
		return false
	}
	s = s[:n]
	for len(s) >= 8 {
		if invalidMediaByte[s[0]]|invalidMediaByte[s[1]]|invalidMediaByte[s[2]]|invalidMediaByte[s[3]]|
			invalidMediaByte[s[4]]|invalidMediaByte[s[5]]|invalidMediaByte[s[6]]|invalidMediaByte[s[7]] != 0 {
			return false
		}
		s = s[8:]
	}
	for i := 0; i < len(s); i++ {
		if invalidMediaByte[s[i]] != 0 {
			return false
		}
	}
	return true
}

func mediaMIME(family, raw string) (string, bool) {
	if len(raw) > 128 {
		return "", false
	}
	if family == "audio" {
		return audioFormatMIME(raw)
	}
	return videoFormatMIME(raw)
}

func mediaPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// HTTPS references are forwarded as supplied. The gateway never resolves,
// downloads, transcodes or logs the remote media here.
func validateMediaURL(family, s string) (string, error) {
	if mediaPrefix(s, "https://") {
		if len(s) > 64<<10 || strings.ContainsAny(s, " \t\r\n\\") {
			return "", fmt.Errorf("%s_url 的 https:// 地址无效", family)
		}
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || u.User != nil {
			return "", fmt.Errorf("%s_url 的 https:// 地址无效", family)
		}
		return "", nil
	}
	if !mediaPrefix(s, "data:") {
		return "", fmt.Errorf("%s_url 需要内联 data URI 或 https:// URL", family)
	}
	i := strings.IndexByte(s[5:min(len(s), 5+4096+1)], ',')
	if i < 0 {
		return "", fmt.Errorf("%s_url 的 data URI 头部无效", family)
	}
	header, body := s[5:5+i], s[5+i+1:]
	typ, params, _ := strings.Cut(header, ";")
	mime, ok := mediaMIME(family, typ)
	if !ok {
		return "", fmt.Errorf("%s_url 的媒体类型不受支持", family)
	}
	for flag := range strings.SplitSeq(params, ";") {
		if strings.EqualFold(strings.TrimSpace(flag), "base64") {
			if !isValidBase64Payload(body) {
				return "", fmt.Errorf("%s_url 的 base64 数据无效", family)
			}
			return mime, nil
		}
	}
	return "", fmt.Errorf("%s_url 的 data URI 缺少 base64 编码标记", family)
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

// The input is one complete, validated object. Borrow fields for this
// request and reject ambiguous descriptors instead of guessing a source.
type mediaPart struct {
	family       string
	location     string
	inlinePrefix string
	rate         int
	original     bool
}

func mediaFields(raw []byte) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || raw[0] != '{' {
		return nil, siwcInvalid("音视频内容块必须为对象")
	}
	fields, duplicates := responseObjectView(raw)
	if duplicates {
		return nil, siwcInvalid("音视频内容块包含重复或无效的字段")
	}
	return fields, nil
}

func mediaString(raw []byte) string {
	if len(raw) < 2 || raw[0] != '"' {
		return ""
	}
	return jsonview.Parse(borrowedJSONString(raw)).Str
}

func readMediaPart(raw []byte, kind string) (mediaPart, error) {
	var p mediaPart
	if isAudioContentBlockType(kind) {
		p.family = "audio"
	} else if isVideoContentBlockType(kind) {
		p.family = "video"
	} else {
		return p, nil
	}
	key := "input_" + p.family
	urlKey := p.family + "_url"
	bad := func(message string) (mediaPart, error) { return mediaPart{}, siwcInvalid(key + " " + message) }
	fields, err := mediaFields(raw)
	if err != nil {
		return mediaPart{}, err
	}
	if fields["file_id"] != nil && string(fields["file_id"]) != "null" && string(fields["file_id"]) != `""` {
		return bad("不支持 file_id，请使用 " + urlKey)
	}
	loc, nested := fields[urlKey], fields[key]
	if string(loc) == "null" {
		loc = nil
	}
	if string(nested) == "null" {
		nested = nil
	}
	format, rate := fields["format"], fields["sample_rate"]
	// Chat clients can supply a URL and an input_audio object carrying
	// just PCM metadata. Two actual sources remain ambiguous.
	if len(loc) > 0 && len(nested) > 0 {
		meta, e := mediaFields(nested)
		if e != nil || len(meta["data"]) != 0 || len(meta["url"]) != 0 || len(meta[urlKey]) != 0 || len(meta["file_id"]) != 0 {
			return bad("只允许一个媒体来源")
		}
		if len(rate) == 0 {
			rate = meta["sample_rate"]
		}
		if len(format) == 0 {
			format = meta["format"]
		}
	}
	if (len(loc) > 0 || len(nested) > 0) && (len(fields["data"]) != 0 || len(fields["url"]) != 0) {
		return bad("只允许一个媒体来源")
	}
	var data json.RawMessage
	if len(loc) > 0 {
		if loc[0] == '{' {
			obj, e := mediaFields(loc)
			if e != nil {
				return mediaPart{}, e
			}
			if obj["data"] != nil || obj["file_id"] != nil || obj[urlKey] != nil {
				return bad("只允许一个媒体来源")
			}
			loc = obj["url"]
			if len(format) == 0 {
				format = obj["format"]
			}
			if len(rate) == 0 {
				rate = obj["sample_rate"]
			}
		} else {
			p.original = kind == key && loc[0] == '"' && len(nested) == 0
		}
		p.location = mediaString(loc)
	} else {
		source := fields
		if len(nested) > 0 {
			source, err = mediaFields(nested)
			if err != nil {
				return mediaPart{}, err
			}
			if len(source["file_id"]) > 0 {
				return bad("不支持 file_id，请使用 " + urlKey)
			}
			if len(source["format"]) > 0 {
				format = source["format"]
			}
			if len(source["sample_rate"]) > 0 {
				rate = source["sample_rate"]
			}
		}
		data = source["data"]
		nestedURL := source[urlKey]
		if nestedURL != nil && source["url"] != nil {
			return bad("只允许一个媒体来源")
		}
		if len(nestedURL) == 0 {
			nestedURL = source["url"]
		}
		if len(nestedURL) > 0 {
			if len(data) > 0 {
				return bad("只允许一个媒体来源")
			}
			p.location = mediaString(nestedURL)
		} else {
			p.location = strings.TrimSpace(mediaString(data))
		}
	}
	if p.location == "" {
		return bad("缺少有效的 " + urlKey + " 或带格式的 data")
	}
	var mime string
	if len(data) > 0 && !mediaPrefix(p.location, "data:") && !mediaPrefix(p.location, "https://") {
		var ok bool
		if len(format) > 256 {
			return bad("媒体类型无效")
		}
		mime, ok = mediaMIME(p.family, mediaString(format))
		if !ok {
			return bad("需要 " + urlKey + " 或有效的 format 媒体类型")
		}
		if !isValidBase64Payload(p.location) {
			return bad("data 不是有效的 base64")
		}
		p.inlinePrefix = "data:" + mime + ";base64,"
	} else {
		mime, err = validateMediaURL(p.family, p.location)
		if err != nil {
			return bad(err.Error())
		}
	}
	if mime == "audio/pcm" {
		if len(format) > 0 && format[0] == '{' {
			if len(format) > 1024 {
				return bad("format.sample_rate 无效")
			}
			pcm := jsonview.Parse(borrowedJSONString(format))
			if err := validatePCMAudioFormat(pcm); err != nil {
				return bad(err.Error())
			}
			p.rate = int(pcm.Get("sample_rate").Int())
		} else {
			if len(rate) > 128 {
				return bad("sample_rate 无效")
			}
			v := jsonview.Parse(borrowedJSONString(rate))
			if v.Type != gjson.Number || v.Num != float64(v.Int()) || v.Int() < 8000 || v.Int() > 48000 {
				return bad("需要 8000~48000 的 sample_rate")
			}
			p.rate = int(v.Int())
			p.original = false
		}
	}
	return p, nil
}

// Encoding into a map is reserved for Chat, where the complete message is
// already being converted to Responses. Native inputs retain unknown metadata.
func (p mediaPart) chatContent() map[string]any {
	m := map[string]any{"type": "input_" + p.family, p.family + "_url": p.inlinePrefix + p.location}
	if p.rate != 0 {
		m["format"] = map[string]any{"type": "audio/pcm", "sample_rate": p.rate}
	}
	return m
}

// readMediaPart has checked every Base64 character. Only the short URI
// header can need JSON escaping. HTTPS references use the normal encoder.
func (p mediaPart) encodedLocation() (json.RawMessage, error) {
	header, payload := p.inlinePrefix, p.location
	if header == "" {
		if !mediaPrefix(payload, "data:") {
			return json.Marshal(payload)
		}
		i := strings.IndexByte(payload, ',')
		if i < 0 {
			return nil, siwcInvalid("媒体地址缺少数据")
		}
		header, payload = payload[:i+1], payload[i+1:]
	}
	quoted, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	dst := make([]byte, 0, len(quoted)+len(payload))
	dst = append(dst, quoted[:len(quoted)-1]...)
	dst = append(dst, payload...)
	return append(dst, '"'), nil
}

func adaptSIWCMediaPart(part json.RawMessage, kind string) (json.RawMessage, bool, error) {
	p, err := readMediaPart(part, kind)
	if err != nil {
		return nil, false, err
	}
	if p.family == "" || p.original {
		return part, false, nil
	}
	fields, err := mediaFields(part)
	if err != nil {
		return nil, false, err
	}
	delete(fields, "input_"+p.family)
	delete(fields, "data")
	delete(fields, "url")
	delete(fields, "sample_rate")
	if p.rate != 0 {
		fields["format"] = json.RawMessage(fmt.Sprintf(`{"type":"audio/pcm","sample_rate":%d}`, p.rate))
	} else if len(fields["format"]) > 0 && fields["format"][0] == '"' {
		delete(fields, "format")
	}
	fields["type"] = json.RawMessage(`"input_` + p.family + `"`)
	fields[p.family+"_url"], err = p.encodedLocation()
	if err != nil {
		return nil, false, siwcInvalid("音视频地址编码失败")
	}
	return marshalResponseObject(fields), true, nil
}

// Compatibility with the private native adapter. Its account and route
// eligibility gates remain independent of SW input validation.
func validateSIWCAudioPart(raw json.RawMessage, validated bool) error {
	_, err := readMediaPart(raw, siwcInputField(raw, "type", validated).String())
	return err
}
func adaptSIWCAudioPart(raw json.RawMessage, validated bool) (json.RawMessage, bool, error) {
	return adaptSIWCMediaPart(raw, siwcInputField(raw, "type", validated).String())
}
