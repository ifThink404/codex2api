package proxy

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

func TestSIWCSharedChatPrefixCrossAccount(t *testing.T) {
	for _, tr := range []string{"http", "ws"} {
		for _, batch := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/batch=%t", tr, batch), func(t *testing.T) {
				setupPlusSharedCacheTest(t, true)
				UpdateRuntimeSettings(func(s RuntimeSettings) RuntimeSettings {
					s.SIWCUnknownSessionEnabled = batch
					s.SIWCForwardMode = database.SIWCForwardStateless
					return s
				})
				e, a, m := siwcTestRuntime(t)
				h := newRootlessPassiveModelTestHandler(t)
				h.siwcOnce.Do(func() { h.siwcRuntime = e })
				e.nextUnknownSession = newTestModelRegistryDB(t).NextSIWCConvergedSession
				a.SIWCTransport = tr
				b := newPlusTestAccount(a.ID()+1, tr)
				otherGrant := newPlusTestAccount(a.ID(), tr)
				for _, acct := range []*auth.Account{a, b, otherGrant} {
					acct.Models = []string{"gpt-6.3-astra"}
				}
				h.store.AddAccount(a)
				credentials := e.credentials
				e.credentials = func(ctx context.Context, acct *auth.Account, hint string) (*auth.SIWCCredentials, int64, error) {
					v, rev, err := credentials(ctx, acct, hint)
					if acct == otherGrant {
						v.ClientID = "oaiapp_test_2"
					}
					return v, rev, err
				}
				type result struct {
					key, session, thread string
					socket               int64
				}
				template := strings.Repeat("shared template ", 320)
				send := func(acct *auth.Account, group, user string, token, channel int, system, explicit string) result {
					t.Helper()
					body := swCacheChatBody(t, system, "one complete input")
					body, err := sjson.SetBytes(body, "model", "gpt-6.3-astra")
					require.NoError(t, err)

					if explicit != "" {
						body, err = sjson.SetBytes(body, "prompt_cache_key", explicit)
						require.NoError(t, err)
					}
					meta := newAPIPolicyMeta{TokenID: token, ChannelID: channel, RootSessionVersion: 1, RootSessionState: newAPIPolicyRootSessionUnavailable}
					c, _ := swCacheChatUser(t, h, body, meta, user)
					ctx := withAccountGroupIdentity(c.Request.Context(), nil, group)
					c.Request = c.Request.WithContext(ctx)
					d := swCacheChatSend(t, c, acct, body)
					require.False(t, d.HistoryRestored)
					reqs := m.snapshot()
					q := reqs[len(reqs)-1]
					require.Equal(t, tr, q.Transport)
					require.False(t, gjson.GetBytes(q.Body, "previous_response_id").Exists())
					require.Len(t, gjson.GetBytes(q.Body, "input").Array(), 2)
					key := gjson.GetBytes(q.Body, "prompt_cache_key").Str
					binding := ctx.Value(siwcBindingKey{}).(*siwcRequestBinding)
					require.Equal(t, explicit == "", binding.chatCacheScope != "")
					require.Len(t, key, 64, group)
					if explicit != "" {
						owner := binding.owner
						require.Equal(t, siwcSharedPromptCacheKey(":team", owner, explicit), key)
					}
					return result{key, q.Header.Get("Session-Id"), q.Header.Get("Thread-Id"), q.Connection}
				}
				var priorKey string
				for _, group := range []string{"Plus", "Team", "unlisted"} {
					first := send(a, group, "42", 7, 1, template, "")
					require.NotEqual(t, priorKey, first.key)
					priorKey = first.key
					for _, acct := range []*auth.Account{b, otherGrant} {
						next := send(acct, group, "42", 7, 1, template, "")
						shared := group != "unlisted"
						require.Equal(t, shared, first.key == next.key, group)
						if !batch || shared {
							// With convergence disabled, transport IDs must retain their grant scope.
							require.Equal(t, batch, first.session == next.session, group)
							require.Equal(t, batch, first.thread == next.thread, group)
						}
						if tr == "ws" {
							require.NotEqual(t, first.socket, next.socket)
						}
					}
					require.NotEqual(t, first.key, send(a, group, "43", 7, 1, template, "").key)
					require.NotEqual(t, first.key, send(a, group, "42", 8, 1, template, "").key)
					require.NotEqual(t, first.key, send(a, group, "42", 7, 2, template, "").key)
					require.NotEqual(t, first.key, send(a, group, "42", 7, 1, "changed "+template, "").key)
				}
				explicit := send(a, "Team", "42", 7, 1, template, "caller-key")
				require.Equal(t, explicit.key, send(b, "Team", "42", 7, 1, "different "+template, "caller-key").key)
				require.NotEqual(t, explicit.key, send(a, "Team", "42", 7, 1, template, "second-key").key)
			})
		}
	}
}
