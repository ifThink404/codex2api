package api

import (
	"fmt"
	"testing"
)

func TestOutputTokenLimitsDoNotUseGlobalModelCap(t *testing.T) {
	for _, key := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
		for _, test := range []struct {
			value string
			valid bool
		}{
			{"", true}, {"1", true}, {"65537", true}, {"100000", true}, {"128000", true},
			{"128001", true}, {"131072", true}, {"262144", true}, {"1000000", true},
			{"0", false}, {"-1", false}, {"1.5", false}, {`"128000"`, false},
			{"true", false}, {"{}", false}, {"[]", false}, {"null", true},
		} {
			t.Run(key+"/"+test.value, func(t *testing.T) {
				field := ""
				if test.value != "" {
					field = fmt.Sprintf(`,%q:%s`, key, test.value)
				}
				body := []byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","messages":[{"role":"user","content":"test"}]%s}`, field))
				validate := ValidateChatCompletionsRequest
				if key == "max_output_tokens" {
					body = []byte(fmt.Sprintf(`{"model":"gpt-6.1-sol","input":"test"%s}`, field))
					validate = ValidateResponsesAPIRequest
				}
				result := validate(body, []string{"gpt-6.1-sol"})
				if result.Valid != test.valid {
					t.Fatalf("valid=%v errors=%+v", result.Valid, result.Errors)
				}
			})
		}
	}
}
