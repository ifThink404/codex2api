package api

import (
	"encoding/json"
	"strings"

	"github.com/codex2api/internal/upstreamprivacy"
	"github.com/codex2api/security"
	"github.com/tidwall/gjson"
)

// PublicError returns a client-only copy. Call ObserveError on the original
// first; retry, availability and administrator evidence must keep their cause.
func PublicError(err *APIError) *APIError {
	if err == nil {
		return nil
	}
	private := upstreamprivacy.PrivateErrorRoute(string(err.Code)) ||
		upstreamprivacy.PrivateErrorRoute(string(err.Type)) || upstreamprivacy.PrivateErrorRoute(err.Message)
	if !private && err.Param != nil {
		private = upstreamprivacy.PrivateErrorRoute(*err.Param)
	}
	if !private && err.Details != nil {
		data, encodeErr := json.Marshal(err.Details)
		private = encodeErr != nil || upstreamprivacy.PrivateErrorValue(gjson.ParseBytes(data), 0)
	}
	if !private {
		return err
	}
	public := *err
	public.Code = ErrorCode(publicErrorText(string(err.Code)))
	public.Type = ErrorType(publicErrorText(string(err.Type)))
	public.Message = publicErrorText(err.Message)
	if err.Param != nil {
		param := publicErrorText(*err.Param)
		public.Param = &param
	}
	if err.Details != nil {
		raw, encodeErr := json.Marshal(err.Details)
		public.Details = nil
		if encodeErr == nil {
			public.Details = publicErrorDetailJSON(raw, 0)
		}
	}
	return &public
}

func publicErrorText(value string) string {
	return upstreamprivacy.Text(security.MaskSensitiveData(upstreamprivacy.ErrorText(value)))
}

var publicErrorFieldSeparators = strings.NewReplacer("_", "", "-", "")

// Clone only error details. RawMessage keeps numbers exact and prevents a
// mutation of the original diagnostic objects shared with the administrator.
func publicErrorDetailJSON(raw json.RawMessage, depth int) json.RawMessage {
	if depth >= 64 {
		return json.RawMessage(`null`)
	}
	v := gjson.ParseBytes(raw)
	if v.Type == gjson.String {
		out, _ := json.Marshal(publicErrorText(v.String()))
		return out
	}
	if v.IsArray() {
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil {
			return json.RawMessage(`null`)
		}
		for i := range values {
			values[i] = publicErrorDetailJSON(values[i], depth+1)
		}
		out, _ := json.Marshal(values)
		return out
	}
	if v.IsObject() {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return json.RawMessage(`null`)
		}
		out := make(map[string]json.RawMessage, len(fields))
		for key, value := range fields {
			field := strings.ToLower(publicErrorFieldSeparators.Replace(key))
			switch field {
			case "authorization", "proxyauthorization", "cookie", "setcookie", "accesstoken", "refreshtoken", "idtoken", "apikey", "password", "secret", "credentials":
				continue
			}
			out[publicErrorText(key)] = publicErrorDetailJSON(value, depth+1)
		}
		encoded, _ := json.Marshal(out)
		return encoded
	}
	return raw
}
