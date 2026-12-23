// Package api provides request validation utilities
package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/codex2api/internal/jsonview"
	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

// ValidationRule represents a validation rule function
type ValidationRule func(value gjson.Result, path string) *ValidationError

// ValidationError represents a validation error
type ValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
	Code    string `json:"code"`
}

// ValidationResult contains all validation errors
type ValidationResult struct {
	Valid  bool              `json:"valid"`
	Errors []ValidationError `json:"errors"`
}

// Validator provides request validation capabilities
type Validator struct {
	Body   []byte
	Errors []ValidationError
}

// NewValidator creates a new validator for the request body
func NewValidator(body []byte) *Validator {
	return &Validator{
		Body:   body,
		Errors: make([]ValidationError, 0),
	}
}

// ValidateRequest validates the request body against validation rules.
//
// 顶层键只遍历一次并缓存，避免对每条规则路径都重新全量扫描请求体。gjson 查一个
// 顶层键时，若该键缺失或排在大字段（如 input）之后，需扫到对象末尾；规则里多为
// 可选键（temperature/top_p/stop/... 通常不存在），逐条 GetBytes 会退化成
// O(rules × body)。大请求体（曾 16MB）上这会造成秒级开销（issue #417）。
func (v *Validator) ValidateRequest(rules map[string][]ValidationRule) *ValidationResult {
	topLevel := make(map[string]gjson.Result)
	gjson.ParseBytes(v.Body).ForEach(func(key, value gjson.Result) bool {
		topLevel[key.String()] = value
		return true
	})
	return v.ValidateFields(rules, func(key string) gjson.Result { return topLevel[key] })
}

// ValidateFields applies the same rules using an existing top-level field index.
// lookup must return a zero Result for an absent field.
func (v *Validator) ValidateFields(rules map[string][]ValidationRule, lookup func(string) gjson.Result) *ValidationResult {
	for path, ruleList := range rules {
		head, rest, nested := strings.Cut(path, ".")
		value := lookup(head)
		if nested {
			value = value.Get(rest)
		}
		for _, rule := range ruleList {
			if err := rule(value, path); err != nil {
				v.Errors = append(v.Errors, *err)
			}
		}
	}

	return &ValidationResult{
		Valid:  len(v.Errors) == 0,
		Errors: v.Errors,
	}
}

// HasErrors returns true if there are validation errors
func (v *Validator) HasErrors() bool {
	return len(v.Errors) > 0
}

// ToAPIError converts validation errors to APIError
func (v *Validator) ToAPIError() *APIError {
	if len(v.Errors) == 0 {
		return nil
	}

	if len(v.Errors) == 1 {
		return NewAPIErrorWithDetails(
			ErrCodeInvalidParameter,
			v.Errors[0].Message,
			ErrorTypeInvalidRequest,
			v.Errors[0],
		)
	}

	var details []ValidationError
	for _, err := range v.Errors {
		details = append(details, err)
	}

	return NewAPIErrorWithDetails(
		ErrCodeInvalidRequest,
		"Multiple validation errors occurred",
		ErrorTypeInvalidRequest,
		details,
	)
}

// ============ Validation Rules ============

// Required validates that a field exists and is not empty
func Required() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' is required", path),
				Code:    "required",
			}
		}
		if value.Type == gjson.Null {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' cannot be null", path),
				Code:    "null_not_allowed",
			}
		}
		if value.Type == gjson.String && strings.TrimSpace(value.String()) == "" {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' cannot be empty", path),
				Code:    "empty_not_allowed",
			}
		}
		return nil
	}
}

// TypeString validates that a field is a string
func TypeString() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() {
			return nil
		}
		if value.Type != gjson.String {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be a string", path),
				Code:    "type_error",
			}
		}
		return nil
	}
}

// TypeNumber validates that a field is a number
func TypeNumber() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() {
			return nil
		}
		if value.Type != gjson.Number {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be a number", path),
				Code:    "type_error",
			}
		}
		return nil
	}
}

// Output token limits are optional integers; SDKs also send explicit null.
// Do not impose a model-wide ceiling before the upstream route is selected:
// Codex/SIWC adapters remove unsupported controls, while native API routes
// retain the caller's limit and let that provider enforce its model ceiling.
func OutputTokenLimit() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if value.Type == gjson.Null {
			return nil
		}
		if value.Type != gjson.Number || value.Float() != float64(value.Int()) {
			return &ValidationError{Field: path, Message: fmt.Sprintf("Field '%s' must be an integer", path), Code: "type_error"}
		}
		return nil
	}
}

// TypeBoolean validates that a field is a boolean
func TypeBoolean() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() {
			return nil
		}
		if value.Type != gjson.True && value.Type != gjson.False {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be a boolean", path),
				Code:    "type_error",
			}
		}
		return nil
	}
}

// TypeArray validates that a field is an array
func TypeArray() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() {
			return nil
		}
		if value.Type != gjson.JSON || !value.IsArray() {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be an array", path),
				Code:    "type_error",
			}
		}
		return nil
	}
}

// TypeObject validates that a field is an object
func TypeObject() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() {
			return nil
		}
		if value.Type != gjson.JSON || value.IsArray() {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be an object", path),
				Code:    "type_error",
			}
		}
		return nil
	}
}

// TypeStringOrObject validates that a field is either a string or an object.
func TypeStringOrObject() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() {
			return nil
		}
		if value.Type == gjson.String {
			return nil
		}
		if value.Type == gjson.JSON && !value.IsArray() {
			return nil
		}
		return &ValidationError{
			Field:   path,
			Message: fmt.Sprintf("Field '%s' must be a string or object", path),
			Code:    "type_error",
		}
	}
}

// MinLength validates minimum string length
func MinLength(min int) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || value.Type != gjson.String {
			return nil
		}
		if len(value.String()) < min {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be at least %d characters", path, min),
				Code:    "min_length",
			}
		}
		return nil
	}
}

// MaxLength validates maximum string length
func MaxLength(max int) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || value.Type != gjson.String {
			return nil
		}
		if len(value.String()) > max {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be at most %d characters", path, max),
				Code:    "max_length",
			}
		}
		return nil
	}
}

// MinValue validates minimum numeric value
func MinValue(min float64) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || value.Type != gjson.Number {
			return nil
		}
		if value.Float() < min {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be at least %v", path, min),
				Code:    "min_value",
			}
		}
		return nil
	}
}

// MaxValue validates maximum numeric value
func MaxValue(max float64) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || value.Type != gjson.Number {
			return nil
		}
		if value.Float() > max {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be at most %v", path, max),
				Code:    "max_value",
			}
		}
		return nil
	}
}

// Range validates numeric range
func Range(min, max float64) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || value.Type != gjson.Number {
			return nil
		}
		v := value.Float()
		if v < min || v > max {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be between %v and %v", path, min, max),
				Code:    "out_of_range",
			}
		}
		return nil
	}
}

// Enum validates that a value is in the allowed set
func Enum(values ...string) ValidationRule {
	allowed := make(map[string]bool)
	for _, v := range values {
		allowed[v] = true
	}
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() {
			return nil
		}
		str := value.String()
		if !allowed[str] {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be one of: %s", path, strings.Join(values, ", ")),
				Code:    "invalid_enum_value",
			}
		}
		return nil
	}
}

// Pattern validates string against regex pattern
func Pattern(pattern string, description string) ValidationRule {
	re, err := regexp.Compile(pattern)
	if err != nil {
		panic(fmt.Sprintf("Invalid regex pattern: %s", pattern))
	}
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || value.Type != gjson.String {
			return nil
		}
		if !re.MatchString(value.String()) {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' %s", path, description),
				Code:    "pattern_mismatch",
			}
		}
		return nil
	}
}

// MinItems validates minimum array length
func MinItems(min int) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || !value.IsArray() {
			return nil
		}
		if int(value.Get("#").Int()) < min {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must have at least %d items", path, min),
				Code:    "min_items",
			}
		}
		return nil
	}
}

// MaxItems validates maximum array length
func MaxItems(max int) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || !value.IsArray() {
			return nil
		}
		if int(value.Get("#").Int()) > max {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must have at most %d items", path, max),
				Code:    "max_items",
			}
		}
		return nil
	}
}

// ============ Chat Completions Validation Rules ============

// ChatCompletionValidationRules returns validation rules for chat completions request
// Note: Fields like 'stop' and 'tool_choice' are not validated strictly here
// because they are ignored/deleted during translation to upstream format.
// Validation is kept permissive to maintain backward compatibility.
func ChatCompletionValidationRules() map[string][]ValidationRule {
	return map[string][]ValidationRule{
		"model":                 {Required(), TypeString(), MaxLength(64)},
		"messages":              {Required(), TypeArray(), MinItems(1), MaxItems(4096), ValidateMessages()},
		"max_tokens":            {OutputTokenLimit(), MinValue(1)},
		"max_completion_tokens": {OutputTokenLimit(), MinValue(1)},
		"temperature":           {TypeNumber(), Range(0, 2)},
		"top_p":                 {TypeNumber(), Range(0, 1)},
		"n":                     {TypeNumber(), MinValue(1), MaxValue(1)},
		"stream":                {TypeBoolean()},
		// stop and tool_choice are intentionally not strictly validated
		// as they are ignored during request translation
		"presence_penalty":  {TypeNumber(), Range(-2, 2)},
		"frequency_penalty": {TypeNumber(), Range(-2, 2)},
		"user":              {TypeString(), MaxLength(256)},
		"reasoning_effort":  {TypeString(), MaxLength(64)},
		"service_tier":      {TypeString(), MaxLength(64)},
		"tools":             {TypeArray()},
		// tool_choice removed from strict validation to maintain backward compatibility
	}
}

// ResponsesAPIValidationRules returns validation rules for responses API request
// Note: input can be either a string or an array of items (validated separately)
func ResponsesAPIValidationRules() map[string][]ValidationRule {
	return ResponsesAPIValidationRulesForModel("")
}

func ResponsesAPIValidationRulesForModel(_ string) map[string][]ValidationRule {
	return map[string][]ValidationRule{
		"model": {Required(), TypeString(), MaxLength(64)},
		// input validation is handled separately to support both string and array formats
		"max_output_tokens": {OutputTokenLimit(), MinValue(1)},
		"temperature":       {TypeNumber(), Range(0, 2)},
		"top_p":             {TypeNumber(), Range(0, 1)},
		"stream":            {TypeBoolean()},
		"stop":              {TypeString(), MaxLength(256)},
		"user":              {TypeString(), MaxLength(256)},
		"reasoning.effort":  {TypeString(), MaxLength(64)},
		"service_tier":      {TypeString(), MaxLength(64)},
		"store":             {TypeBoolean()},
		"truncation":        {TypeString(), Enum("auto", "disabled")},
		"tools":             {TypeArray()},
		"tool_choice":       {TypeStringOrObject(), MaxLength(64)},
		"input":             {ValidateInput()},
	}
}

// ValidateChatCompletionsRequest validates a chat completions request with model validation
func ValidateChatCompletionsRequest(body []byte, supportedModels []string) *ValidationResult {
	rules := ChatCompletionValidationRules()
	rules["model"] = append(rules["model"], ModelValidator(supportedModels))
	validator := NewValidator(body)
	return validator.ValidateRequest(rules)
}

// ValidateResponsesAPIRequest validates a responses API request with model validation
func ValidateResponsesAPIRequest(body []byte, supportedModels []string) *ValidationResult {
	rules := ResponsesAPIValidationRulesForModel(gjson.GetBytes(body, "model").String())
	rules["model"] = append(rules["model"], ModelValidator(supportedModels))
	validator := NewValidator(body)
	return validator.ValidateRequest(rules)
}

// ============ Gin Middleware ============

// ValidationMiddleware creates a middleware that validates request body
func ValidationMiddleware(rules map[string][]ValidationRule) gin.HandlerFunc {
	return func(c *gin.Context) {
		// Skip if not a POST/PUT/PATCH request
		if c.Request.Method != "POST" && c.Request.Method != "PUT" && c.Request.Method != "PATCH" {
			c.Next()
			return
		}

		// Read body
		body, err := c.GetRawData()
		if err != nil {
			SendError(c, NewAPIError(ErrCodeInvalidRequest, "Failed to read request body", ErrorTypeInvalidRequest))
			c.Abort()
			return
		}

		// Store body for later use and restore c.Request.Body
		c.Set("raw_body", body)
		c.Request.Body = io.NopCloser(bytes.NewReader(body))

		// Validate
		validator := NewValidator(body)
		result := validator.ValidateRequest(rules)

		if !result.Valid {
			apiErr := validator.ToAPIError()
			SendError(c, apiErr)
			c.Abort()
			return
		}

		c.Next()
	}
}

// ModelValidator validates model names
func ModelValidator(supportedModels []string) ValidationRule {
	validModels := make(map[string]bool)
	for _, m := range supportedModels {
		validModels[m] = true
	}
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || value.Type != gjson.String {
			return nil
		}
		model := value.String()
		if !validModels[model] {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Model '%s' is not supported", model),
				Code:    "unsupported_model",
			}
		}
		return nil
	}
}

// ValidateModel validates model name against supported models
func ValidateModel(body []byte, supportedModels []string, path string) *ValidationError {
	value := gjson.GetBytes(body, path)
	if !value.Exists() || value.Type != gjson.String {
		return nil
	}

	validModels := make(map[string]bool)
	for _, m := range supportedModels {
		validModels[m] = true
	}

	model := value.String()
	if !validModels[model] {
		return &ValidationError{
			Field:   path,
			Message: fmt.Sprintf("Model '%s' is not supported", model),
			Code:    "unsupported_model",
		}
	}
	return nil
}

// ParseFloat safely parses a float from string
func ParseFloat(s string) (float64, error) {
	return strconv.ParseFloat(s, 64)
}

// ParseInt safely parses an int from string
func ParseInt(s string) (int64, error) {
	return strconv.ParseInt(s, 10, 64)
}

// IsValidJSON validates if a string is valid JSON
func IsValidJSON(s string) bool {
	var js interface{}
	return json.Unmarshal([]byte(s), &js) == nil
}

// ValidateJSONField validates that a field contains valid JSON
func ValidateJSONField() ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || value.Type != gjson.String {
			return nil
		}
		if !IsValidJSON(value.String()) {
			return &ValidationError{
				Field:   path,
				Message: fmt.Sprintf("Field '%s' must be valid JSON", path),
				Code:    "invalid_json",
			}
		}
		return nil
	}
}

// ValidateMessages validates the messages array structure
func ValidateMessages() ValidationRule { return validateMessages(false) }

// IndexedChatMessageRules is for a syntax-checked array. Keep count errors
// independent of field errors, just as MinItems, MaxItems and ValidateMessages do.
func IndexedChatMessageRules() []ValidationRule {
	return []ValidationRule{Required(), TypeArray(), func(value gjson.Result, path string) *ValidationError {
		if !value.IsArray() {
			return nil
		}
		count := 0
		if !jsonview.Visit(value.Raw, func(_, _ string, _ int) bool { count++; return count <= 4096 }) {
			count = int(value.Get("#").Int())
		}
		switch {
		case count < 1:
			return MinItems(1)(value, path)
		case count > 4096:
			return MaxItems(4096)(value, path)
		default:
			return nil
		}
	}, validateMessages(true)}
}

func validateMessages(indexed bool) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || !value.IsArray() {
			return nil
		}

		validRoles := map[string]bool{
			"system":    true,
			"developer": true,
			"user":      true,
			"assistant": true,
			"tool":      true,
		}

		var failure *ValidationError
		var failedAt int64
		check := func(index, message gjson.Result) bool {
			role := jsonview.Field(message, "role").String()
			switch {
			case role == "":
				failure = &ValidationError{
					Field:   fmt.Sprintf("%s.%d.role", path, index.Int()),
					Message: fmt.Sprintf("Message at index %d is missing 'role' field", index.Int()),
					Code:    "missing_message_role",
				}
			case !validRoles[role]:
				failure = &ValidationError{
					Field:   fmt.Sprintf("%s.%d.role", path, index.Int()),
					Message: fmt.Sprintf("Invalid role '%s' at message index %d", role, index.Int()),
					Code:    "invalid_message_role",
				}
			case role != "tool" && !jsonview.HasField(message, "content") && !(role == "assistant" && message.Get("tool_calls").Exists()):
				failure = &ValidationError{
					Field:   fmt.Sprintf("%s.%d.content", path, index.Int()),
					Message: fmt.Sprintf("Message at index %d is missing 'content' field", index.Int()),
					Code:    "missing_message_content",
				}
			default:
				return true
			}
			failedAt = index.Int()
			return false
		}
		if indexed {
			i := 0
			if jsonview.Visit(value.Raw, func(_, raw string, _ int) bool {
				index := gjson.Result{Type: gjson.Number, Num: float64(i)}
				i++
				return check(index, jsonview.Parse(raw))
			}) {
				return failure
			}
			failure = nil
		}
		value.ForEach(check)
		// ForEach can yield fragments of an incomplete array. The legacy
		// index-based reader only validated entries counted by gjson.
		if failure != nil && failedAt >= value.Get("#").Int() {
			return nil
		}
		return failure
	}
}

// ValidateInput validates the input array for Responses API
func ValidateInput() ValidationRule { return validateInput(false) }

// ValidateIndexedInput applies the same input rules to an array from a
// syntax-checked request. Unknown types and empty arrays keep the same errors.
func ValidateIndexedInput() ValidationRule { return validateInput(true) }

func validateInput(indexed bool) ValidationRule {
	return func(value gjson.Result, path string) *ValidationError {
		if !value.Exists() || !value.IsArray() {
			return nil
		}

		// GPT-5.6 store=false conversations can replay opaque encrypted
		// context as a first-class input item. The prompt guard recognizes
		// and deliberately does not inspect the ciphertext; validation must
		// still allow the item to reach the upstream Responses endpoint.
		validTypes := map[string]bool{
			"message": true,
			// multi-agent 会话的代理间消息历史项,续会话时随 input 回放,上游原生接受
			"agent_message":           true,
			"reasoning":               true,
			"function_call":           true,
			"function_call_output":    true,
			"tool_call":               true,
			"local_shell_call":        true,
			"local_shell_call_output": true,
			"shell_call":              true,
			"shell_call_output":       true,
			"apply_patch_call":        true,
			"apply_patch_call_output": true,
			"tool_search_call":        true,
			"tool_search_output":      true,
			"custom_tool_call":        true,
			"custom_tool_call_output": true,
			"mcp_tool_call":           true,
			"mcp_tool_call_output":    true,
			"mcp_call":                true,
			"mcp_list_tools":          true,
			"mcp_approval_request":    true,
			"mcp_approval_response":   true,
			"additional_tools":        true,
			"configuration_update":    true,
			"code_interpreter_call":   true,
			"computer_call":           true,
			"computer_call_output":    true,
			"file_search_call":        true,
			"item_reference":          true,
			"image_generation_call":   true,
			"web_search_call":         true,
			"compaction":              true,
			"compaction_trigger":      true,
			"context_compaction":      true,
			"encrypted_content":       true,
			"input_text":              true,
			"input_image":             true,
			"input_audio":             true,
			"audio":                   true,
			"audio_url":               true,
			"input_video":             true,
			"video":                   true,
			"video_url":               true,
			"output_text":             true,
			"refusal":                 true,
			"input_file":              true,
			"computer_screenshot":     true,
			"summary_text":            true,
			"file":                    true,
			"image":                   true,
		}

		// 单次 ForEach 遍历，避免按下标 value.Get("i.type") 随机访问——gjson 数组按
		// 索引访问每次都从头扫描，对大 input 数组是 O(N²)，大请求体上退化到秒级
		// (issue #417)。空数组由 sawItem 判定。
		var verr *ValidationError
		idx := 0
		sawItem := false
		check := func(item gjson.Result) bool {
			sawItem = true
			itemType := jsonview.Field(item, "type").String()
			// If no explicit type is provided, accept the item. This allows
			// message-style inputs (e.g., {role, content}) and other variants
			// that are handled elsewhere in the codebase without requiring
			// clients to set type explicitly.
			if itemType != "" && !validTypes[itemType] {
				verr = &ValidationError{
					Field:   fmt.Sprintf("%s.%d.type", path, idx),
					Message: fmt.Sprintf("Invalid input type '%s' at index %d", itemType, idx),
					Code:    "invalid_input_type",
				}
				return false
			}
			idx++
			return true
		}
		if indexed && len(value.Raw) >= 4096 {
			// Strings and nested arrays have no direct "type" member. A raw
			// object is sufficient for the field reader, even with duplicate keys.
			if !jsonview.Visit(value.Raw, func(_, raw string, _ int) bool {
				if raw[0] == '{' {
					return check(gjson.Result{Type: gjson.JSON, Raw: raw})
				}
				return check(gjson.Result{})
			}) {
				idx, sawItem, verr = 0, false, nil
				value.ForEach(func(_, item gjson.Result) bool { return check(item) })
			}
		} else {
			value.ForEach(func(_, item gjson.Result) bool { return check(item) })
		}
		if verr != nil {
			return verr
		}
		if !sawItem {
			return &ValidationError{
				Field:   path,
				Message: "Input array cannot be empty",
				Code:    "empty_input",
			}
		}
		return nil
	}
}
