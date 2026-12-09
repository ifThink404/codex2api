package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestPhase2ModuleB2AndB3ProxyExtraction(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("B2: spoofed Session-Id header and body conversation are weak anchors, previous_response_id is strong", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		req.Header.Set("Session-Id", "fake-client-session-123")
		c.Request = req

		body := []byte(`{"model":"gpt-6.2-sol","input":[{"role":"user","content":"Tell me a story"}]}`)
		in := extractAntiDistillInput(c, body, "/v1/responses", "gpt-6.2-sol")
		require.Equal(t, "fake-client-session-123", in.SessionID)
		require.True(t, in.SessionFromCacheKeyOnly, "B2: client-supplied Session-Id header must be downgraded to weak anchor")

		// Body conversation without server-confirmed root is also weak
		w2 := httptest.NewRecorder()
		c2, _ := gin.CreateTestContext(w2)
		c2.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		bodyConv := []byte(`{"model":"gpt-6.2-sol","conversation":"conv_fake_999","input":[{"role":"user","content":"Hello"}]}`)
		inConv := extractAntiDistillInput(c2, bodyConv, "/v1/responses", "gpt-6.2-sol")
		require.Equal(t, "conv_fake_999", inConv.SessionID)
		require.True(t, inConv.SessionFromCacheKeyOnly, "B2: client-supplied body conversation must be weak anchor")

		// previous_response_id remains strong
		w3 := httptest.NewRecorder()
		c3, _ := gin.CreateTestContext(w3)
		c3.Request = httptest.NewRequest(http.MethodPost, "/v1/responses", nil)
		bodyPrev := []byte(`{"model":"gpt-6.2-sol","previous_response_id":"resp_real_123","input":[{"role":"user","content":"Continue"}]}`)
		inPrev := extractAntiDistillInput(c3, bodyPrev, "/v1/responses", "gpt-6.2-sol")
		require.Equal(t, "resp_real_123", inPrev.SessionID)
		require.False(t, inPrev.SessionFromCacheKeyOnly, "B2: previous_response_id must remain a strong session anchor")
	})

	t.Run("B3: fake 3-turn placeholder shell is penetrated; normal long multi-turn is untouched", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)

		fakeShell := []byte(`{"model":"gpt-6.2-sol","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"ok"},{"role":"user","content":"Solve this competition math problem in full detail with step by step reasoning."}]}`)
		inFake := extractAntiDistillInput(c, fakeShell, "/v1/chat/completions", "gpt-6.2-sol")
		require.Equal(t, 1, inFake.MessageCount, "B3: fake 3-turn placeholder shell must be collapsed to single bare turn")
		require.False(t, inFake.HasAssistantTurn, "B3: fake assistant placeholder must be stripped")
		require.Contains(t, inFake.PromptText, "competition math problem")

		// Normal multi-turn with >= 256 bytes of prior context is untouched
		longPrior := strings.Repeat("This is a genuine multi-turn software engineering discussion with substantial context. ", 5)
		realMulti := []byte(`{"model":"gpt-6.2-sol","messages":[{"role":"user","content":"` + longPrior + `"},{"role":"assistant","content":"Sure, here is the analysis."},{"role":"user","content":"Now refactor it."}]}`)
		inReal := extractAntiDistillInput(c, realMulti, "/v1/chat/completions", "gpt-6.2-sol")
		require.Equal(t, 3, inReal.MessageCount, "B3: normal long multi-turn conversation must remain untouched")
		require.True(t, inReal.HasAssistantTurn)
	})
}
