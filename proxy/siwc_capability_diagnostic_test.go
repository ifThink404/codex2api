package proxy

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func TestSIWCWireCapabilityHistoryBoundary(t *testing.T) {
	setCipherPolicy(t, true)
	items := []json.RawMessage{
		json.RawMessage(`{"type":"agent_message","id":"a","content":[{"type":"encrypted_content","encrypted_content":"private-task"}]}`),
		json.RawMessage(`{"type":"message","role":"assistant","phase":"final_answer","content":"done"}`),
		json.RawMessage(`{"role":"user","content":"next"}`),
	}
	body, err := json.Marshal(map[string]any{"model": "gpt-6-astra", "input": items})
	require.NoError(t, err)
	a := &auth.Account{DBID: 1}
	v := &auth.SIWCCredentials{}
	for _, ws := range []bool{false, true} {
		wire, _, err := prepareSIWCRequest(body, ws)
		require.NoError(t, err)
		require.EqualValues(t, 2, gjson.GetBytes(wire, "input.#").Int())
		require.NotContains(t, string(wire), "private-task")
		require.Contains(t, string(wire), "next")
	}
	wire, _, err := prepareSIWCWireItems(t.Context(), body, items[2:], "resp_ok", a, v, "test", items, nil)
	require.NoError(t, err)
	require.EqualValues(t, 1, gjson.GetBytes(wire, "input.#").Int())
	require.NotContains(t, string(wire), "private-task")
	// On a failed WS reuse the full frame is re-encoded before HTTP transmission.
	wire, _, err = prepareSIWCHTTPRequestContext(t.Context(), body, a, v, "test")
	require.NoError(t, err)
	require.EqualValues(t, 2, gjson.GetBytes(wire, "input.#").Int())
	require.NotContains(t, string(wire), "private-task")
}

func TestSIWCWireCapabilityErrorShapes(t *testing.T) {
	for _, failure := range []string{`{"error":{"code":"subscription_sharing_unsupported_capability"}}`, `{"response":{"error":{"code":"subscription_sharing_unsupported_capability"}}}`, `{"type":"error","code":"subscription_sharing_unsupported_capability"}`} {
		audit := &upstreamTraceAudit{current: &upstreamTraceAttempt{}}
		ctx := context.WithValue(t.Context(), upstreamTraceContextKey{}, audit)
		wire := []byte(`{"input":[{"role":"user","content":[{"type":"input_text","text":"private-body"},{"type":"private-part"}]},{"type":"private-item"}]}`)
		recordSIWCWireRejection(ctx, UpstreamTransportObserver(ctx), wire, []byte(failure))
		d := snapshotUpstreamTrace(ctx).Transport.SIWCCapability
		require.NotNil(t, d)
		require.Equal(t, 2, d.Items)
		require.Equal(t, 1, d.ItemTypes["other"])
		require.Equal(t, 1, d.SpecialItems[0].Index)
		require.Equal(t, 1, d.PartSamples[1].Index)
		require.Equal(t, 0, d.PartSamples[1].Item)
		j, err := json.Marshal(d)
		require.NoError(t, err)
		require.NotContains(t, string(j), "private")
	}
}

func TestSIWCWireCapabilityParentRedelivery(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("parent adapter integration requires Python 3")
	}
	for _, mode := range []string{"http", "ws"} {
		t.Run(mode, func(t *testing.T) {
			h, _, a, up := siwcTestHandler(t)
			setCipherPolicy(t, true)
			a.SIWCTransport = mode
			router := gin.New()
			router.POST("/v1/responses", func(c *gin.Context) {
				c.Set(contextAPIKeyID, int64(7))
				c.Set(contextAPIKeyRow, &database.APIKeyRow{ID: 7})
				h.Responses(c)
			})
			server := httptest.NewServer(router)
			defer server.Close()
			cmd := exec.CommandContext(t.Context(), python, "-B", "-c", `
import sys,json,urllib.request,urllib.error
sys.path.insert(0,'../clients/siwc')
from siwc_parent_delivery import RetainedTask,submit_with_redelivery
codes=[]
def send(body):
    req=urllib.request.Request(sys.argv[1]+'/v1/responses',data=json.dumps(body).encode(),headers={'Content-Type':'application/json'})
    try: r=urllib.request.urlopen(req,timeout=5)
    except urllib.error.HTTPError as exc: r=exc
    with r: codes.append(r.status); return r.status,json.load(r)
task=RetainedTask('amsg_a','/root','/root/w','NEW_TASK','original task')
body={'model':'gpt-6-astra','input':[{'type':'agent_message','id':task.item_id,'author':task.author,'recipient':task.recipient,'content':[{'type':'encrypted_content','encrypted_content':'opaque'}]}, {'role':'assistant','content':'prior work'}, {'role':'user','content':'continue'}],'stream':False}
status,_=submit_with_redelivery(send,body,{task.item_id:task})
assert (status,codes)==(200,[200]),(status,codes)
`, server.URL)
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, string(out))
			seen := up.snapshot()
			require.Len(t, seen, 1)
			require.Contains(t, string(seen[0].Body), "original task")
			require.NotContains(t, string(seen[0].Body), "opaque")
		})
	}
}

func TestSIWCWireCapabilityObservationOnTransport(t *testing.T) {
	const failure = `{"type":"error","error":{"code":"subscription_sharing_unsupported_capability","type":"invalid_request_error","message":"not supported","param":"input"}}`
	for _, mode := range []string{"ws", "http"} {
		t.Run(mode, func(t *testing.T) {
			e, a, _ := siwcTestRuntime(t)
			a.SIWCTransport = mode
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(400)
					io.WriteString(w, failure)
					return
				}
				conn, err := ws.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer conn.CloseNow()
				if _, _, err := conn.Read(r.Context()); err == nil {
					_ = conn.Write(r.Context(), ws.MessageText, []byte(failure))
				}
			}))
			defer server.Close()
			e.endpoint = server.URL
			ctx := context.WithValue(t.Context(), upstreamTraceContextKey{}, &upstreamTraceAudit{})
			resp, err := e.execute(ctx, a, []byte(`{"model":"gpt-6-astra","input":[{"type":"synthetic-unknown-kind","value":"business"}],"stream":true}`), "", t.Name(), "root")
			require.NoError(t, err)
			_, err = io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.NoError(t, resp.Body.Close())
			tr := snapshotUpstreamTrace(ctx).Transport
			require.NotNil(t, tr)
			require.NotNil(t, tr.SIWCCapability)
			require.Equal(t, 1, tr.SIWCCapability.ItemTypes["other"])
		})
	}
}
