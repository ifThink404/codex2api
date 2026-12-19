package proxy

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/codex2api/security/anticyber"
	"github.com/codex2api/security/promptfilter"
	"github.com/gin-gonic/gin"
)

func TestAntiCyberSharesOnlySameFrameWithGuard(t *testing.T) {
	gin.SetMode(gin.TestMode)
	prev := defaultAntiCyberEnginePtr.Load()
	t.Cleanup(func() { defaultAntiCyberEnginePtr.Store(prev) })
	cy := anticyber.DefaultConfig()
	cy.Enabled = true
	cy.Mode = anticyber.ModeEnforce
	cy.ProtectionLevel = anticyber.ProtectionStrict
	engine := anticyber.NewEngine(cy, nil)
	t.Cleanup(engine.Close)
	defaultAntiCyberEnginePtr.Store(engine)
	guard := promptGuardTestConfig()
	guard.Mode = promptfilter.ModeMonitor
	h := newPromptGuardTestHandler(guard)
	t.Cleanup(h.store.Stop)
	const endpoint = "/v1/responses"
	for _, tr := range []promptfilter.Transport{promptfilter.TransportHTTP, promptfilter.TransportWebSocket} {
		t.Run(string(tr), func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest("POST", endpoint, nil)
			c.Set(contextAPIKeyID, int64(1))
			body := []byte(`{"input":[{"role":"assistant","content":"` + strings.Repeat("old context ", 1024) + `"},{"role":"user","content":"draw calendar"}]}`)
			if d := h.evaluateAntiCyber(c, body, endpoint, "gpt-6-astra", tr); d.Blocked {
				t.Fatalf("unexpected block %+v", d)
			}
			state := promptRequestSecurityState(c)
			if state.preparedGuard == nil {
				t.Fatal("did not share the JSON pass")
			}
			body[bytes.Index(body, []byte("draw calendar"))] = 'D'
			r := h.evaluatePromptGuard(c, body, body, endpoint, "gpt-6-astra", tr)
			if state.preparedGuard != nil {
				t.Fatal("reusable view retained beyond evaluation")
			}
			matched := false
			for _, seg := range r.Envelope.Segments {
				if seg.Origin == promptfilter.OriginCurrentUser && seg.Text == "Draw calendar" {
					matched = true
				}
			}
			if !matched {
				t.Fatal("body changed in place but previous view was reused")
			}
			h.evaluateAntiCyber(c, body, endpoint, "gpt-6-astra", tr)
			if state.preparedGuard == nil {
				t.Fatal("second pass was not prepared")
			}
			resetPromptRequestSecurityFrame(c)
			if promptRequestSecurityState(c).preparedGuard != nil {
				t.Fatal("leaked guard view across frames")
			}
			h.evaluateAntiCyber(c, []byte(`{"input":"hello"}`), endpoint, "gpt-6-astra", tr)
			if promptRequestSecurityState(c).preparedGuard != nil {
				t.Fatal("tiny request created prepared state")
			}
		})
	}
}
