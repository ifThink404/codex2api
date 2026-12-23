package proxy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ws "github.com/coder/websocket"
	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/codex2api/internal/swgateway"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

func swObservedCookie(n int) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"host":"chat.gateway.unified-%d.api.openai.com"}`, n)))
	return "__oailb=eyJhbGciOiJFUzI1NiJ9." + payload + ".c2ln; Secure; Path=/"
}

func TestSWGatewayObservationActualHTTPAndWebSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	var mu sync.Mutex
	rows := make(map[swgateway.Key]swgateway.Observation)
	go func() {
		defer close(done)
		RunSWGatewaySampler(ctx, func(_ context.Context, b []swgateway.Observation) error {
			mu.Lock()
			defer mu.Unlock()
			for _, v := range b {
				rows[v.Key] = v
			}
			return nil
		})
	}()
	t.Cleanup(func() { cancel(); <-done })
	require.Eventually(t, func() bool { return activeSWGatewaySampler.Load() != nil }, time.Second, 2*time.Millisecond)
	for i, transport := range []string{"http", "ws", "ws"} {
		e, a, m := siwcTestRuntime(t)
		reg := fmt.Sprintf("selected-%d", i)
		// Snapshot and parent default deliberately differ. These fixtures have
		// no child lease so the observer must use the resolved credential.
		lookup := e.credentials
		e.credentials = func(ctx context.Context, a *auth.Account, rejected string) (*auth.SIWCCredentials, int64, error) {
			v, rev, err := lookup(ctx, a, rejected)
			v.RegistrationID, v.RegistrationAccountID = reg, a.ID()
			return v, rev, err
		}
		a.SIWCTransport = transport
		m.responseHeaders = http.Header{"Set-Cookie": []string{swObservedCookie(i + 10)}}
		if i == 2 {
			m.preamble = []byte(fmt.Sprintf(`{"type":"codex.response.metadata","headers":{"set-cookie":[%q]}}`, swObservedCookie(42)))
			m.additionalEvents = [][]byte{[]byte(fmt.Sprintf(`{"type":"response.output_text.delta","delta":"ordinary","headers":{"Set-Cookie":%q}}`, swObservedCookie(99)))}
		}
		siwcTestCall(t, e, a, "gateway-test", siwcTestBody("", transport))
	}
	require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(rows) == 3 }, 20*time.Second, 50*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	for i, n := range []int{10, 11, 42} {
		row, found := rows[swgateway.Key{AccountID: 91871, RegistrationID: fmt.Sprintf("selected-%d", i)}]
		require.True(t, found)
		require.Equal(t, n, row.ServerNumber)
		require.Equal(t, []string{"http", "websocket", "websocket"}[i], row.Transport)
	}
}

func TestSWGatewayRegistrationSource(t *testing.T) {
	account := &auth.Account{DBID: 100, SIWCRegistrationID: "changed-parent-default"}
	credential := &auth.SIWCCredentials{RegistrationID: "resolved", RegistrationAccountID: account.ID()}
	require.Equal(t, "resolved", siwcGatewayKey(t.Context(), account, credential).RegistrationID)
	lease := &auth.SIWCAgentLease{ParentAccountID: account.ID(), SIWCAgentSelection: auth.SIWCAgentSelection{RegistrationID: "leased"}}
	require.Empty(t, siwcGatewayKey(auth.WithSIWCAgentLease(t.Context(), lease), account, credential).RegistrationID)
	lease.RegistrationID = credential.RegistrationID
	require.Equal(t, "resolved", siwcGatewayKey(auth.WithSIWCAgentLease(t.Context(), lease), account, credential).RegistrationID)
	lease.ParentAccountID++
	require.Empty(t, siwcGatewayKey(auth.WithSIWCAgentLease(t.Context(), lease), account, credential).RegistrationID)
	require.Empty(t, siwcGatewayKey(t.Context(), &auth.Account{DBID: 101}, credential).RegistrationID)
	require.Empty(t, siwcGatewayKey(t.Context(), account, nil).RegistrationID)
	raw, err := json.Marshal(credential)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "resolved")
}

func gatewaySiblingStore(t *testing.T) (*auth.Store, *auth.Account) {
	t.Helper()
	h := newWindowAuthorizationHandler(t)
	var parent int64
	for _, id := range []string{"gateway-reg-primary", "gateway-reg-other"} {
		cred := &auth.SIWCCredentials{Type: "chatgpt_siwc", Issuer: auth.SIWCIssuer, ClientID: "oaiapp_" + id, Subject: "common-subject", AccessToken: "test-" + id, RefreshToken: "refresh-" + id, ExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"resource.invoke", "chatgpt.tokens.use.direct"}}
		fields, err := auth.SIWCCredentialFields(cred)
		require.NoError(t, err)
		_, parent, _, err = h.db.SaveNewSIWCAuthorization(t.Context(), &database.SIWCRecord{ID: id, ClientID: cred.ClientID, Subject: cred.Subject, Credentials: fields}, parent)
		require.NoError(t, err)
	}
	for _, id := range []string{"gateway-reg-primary", "gateway-reg-other"} {
		require.NoError(t, h.db.UpdateSIWCAgent(t.Context(), parent, id, database.SIWCAgentSettings{Enabled: true, Label: "same label"}))
		_, err := h.db.SaveSIWCAgentWarmup(t.Context(), parent, id, database.SIWCAgentWarmupState{FirstUsedAtMS: time.Now().Add(-time.Hour).UnixMilli()})
		require.NoError(t, err)
	}
	store := auth.NewStore(h.db, nil, &database.SystemSettings{MaxConcurrency: 2})
	t.Cleanup(store.Stop)
	require.NoError(t, store.LoadAccountByID(t.Context(), parent))
	account := store.FindByID(parent)
	return store, account
}

func TestSWGatewayExplicitGrantSnapshotFromStore(t *testing.T) {
	store, account := gatewaySiblingStore(t)
	parent := account.ID()
	defaultID, _, _, _ := account.SIWCConfig()
	selected := "gateway-reg-other"
	if defaultID == selected {
		selected = "gateway-reg-primary"
	}
	ctx := auth.WithSIWCRegistration(t.Context(), selected)
	v, _, err := store.SIWCAccountCredentialsAfterRejection(ctx, account, "")
	require.NoError(t, err)
	require.Equal(t, selected, v.RegistrationID)
	require.Equal(t, "test-"+selected, v.AccessToken)
	require.Equal(t, swgateway.Key{AccountID: parent, RegistrationID: selected}, siwcGatewayKey(ctx, account, v))
}

func TestSWGatewaySiblingGrantsCrossedResponsesAndSocketReuse(t *testing.T) {
	store, account := gatewaySiblingStore(t)
	const a = "gateway-reg-primary"
	const b = "gateway-reg-other"
	// Both children belong to the same parent/subject and use exactly the
	// same endpoint, proxy, caller and display label. The real credential row
	// and lease registration are the only way to separate the observations.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	samples := make(chan []swgateway.Observation, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunSWGatewaySampler(ctx, func(_ context.Context, batch []swgateway.Observation) error {
			samples <- append([]swgateway.Observation(nil), batch...)
			return nil
		})
	}()
	t.Cleanup(func() { cancel(); <-done })
	require.Eventually(t, func() bool { return activeSWGatewaySampler.Load() != nil }, time.Second, time.Millisecond)

	enteredA := make(chan struct{})
	releaseA := make(chan struct{})
	var unpause sync.Once
	allowA := func() { unpause.Do(func() { close(releaseA) }) }
	defer allowA()
	var wsTurnsB atomic.Int64
	wsB := &siwcMock{additionalEvents: [][]byte{[]byte(`{"type":"codex.response.metadata","headers":{}}`)}}
	wsB.transformEvent = func(event []byte) []byte {
		if gjson.GetBytes(event, "type").Str == "codex.response.metadata" {
			n := 41 + wsTurnsB.Add(1)
			return []byte(fmt.Sprintf(`{"type":"codex.response.metadata","headers":{"Set-Cookie":%q}}`, swObservedCookie(int(n))))
		}
		return event
	}
	other := &siwcMock{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer test-" + a:
			if r.Method == http.MethodPost {
				close(enteredA)
				select {
				case <-releaseA:
				case <-r.Context().Done():
					return
				}
				w.Header().Set("Set-Cookie", swObservedCookie(11))
			} else {
				w.Header().Set("Set-Cookie", swObservedCookie(31))
			}
			other.ServeHTTP(w, r)
		case "Bearer test-" + b:
			if r.Method == http.MethodGet {
				w.Header().Set("Set-Cookie", swObservedCookie(32))
				wsB.ServeHTTP(w, r)
			} else {
				w.Header().Set("Set-Cookie", swObservedCookie(22))
				other.ServeHTTP(w, r)
			}
		default:
			w.WriteHeader(403)
		}
	}))
	t.Cleanup(server.Close)
	e := newSIWCExecutor(nil)
	t.Cleanup(e.close)
	e.endpoint = server.URL
	e.client = func(string) (*http.Client, error) { return server.Client(), nil }
	e.credentials = store.SIWCAccountCredentialsAfterRejection
	call := func(id, previous string) (string, error) {
		callCtx, stop := context.WithTimeout(auth.WithSIWCRegistration(ctx, id), 5*time.Second)
		defer stop()
		l, err := store.AcquireSIWCAgent(callCtx, account, "caller", "thread-"+id, previous, "gpt-6-astra")
		if err != nil {
			return "", err
		}
		if l == nil {
			return "", errors.New("missing child lease")
		}
		defer l.Close()
		callCtx = auth.WithSIWCAgentLease(callCtx, l)
		resp, err := e.execute(callCtx, account, []byte(siwcTestBody(previous, "hello")), "", "caller", "thread-"+id)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		var responseID string
		err = ReadSSEStreamWithEvent(resp.Body, func(_ string, event []byte) bool {
			if gjson.GetBytes(event, "type").Str == "response.completed" {
				responseID = gjson.GetBytes(event, "response.id").Str
			}
			return true
		})
		return responseID, err
	}
	mode := func(value string) { account.Mu().Lock(); account.SIWCTransport = value; account.Mu().Unlock() }
	mode("ws")
	_, err := call(a, "")
	require.NoError(t, err)
	mode("http")
	aResult := make(chan error, 1)
	go func() { _, err := call(a, ""); aResult <- err }()
	select {
	case <-enteredA:
	case err := <-aResult:
		t.Fatalf("first header missing: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no A request")
	}
	_, err = call(b, "")
	require.NoError(t, err)
	allowA()
	require.NoError(t, <-aResult)
	mode("ws")
	prior, err := call(b, "")
	require.NoError(t, err)
	require.NotEmpty(t, prior)
	_, err = call(b, prior)
	require.NoError(t, err)
	require.EqualValues(t, 1, wsB.handshakes.Load())
	require.EqualValues(t, 2, wsTurnsB.Load())

	// A real socket handshook as A. Once an ambiguous/mismatched B turn is
	// seen, neither that turn nor any later uncorrelated frame can be observed.
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		for {
			if _, _, err = conn.Read(r.Context()); err != nil {
				return
			}
			frame := []byte(fmt.Sprintf(`{"type":"codex.response.metadata","headers":{"Set-Cookie":%q}}`, swObservedCookie(99)))
			if conn.Write(r.Context(), ws.MessageText, frame) != nil {
				return
			}
			if conn.Write(r.Context(), ws.MessageText, []byte(`{"type":"response.completed"}`)) != nil {
				return
			}
		}
	}))
	t.Cleanup(wsServer.Close)
	conn, _, err := ws.Dial(ctx, "ws"+strings.TrimPrefix(wsServer.URL, "http"), nil)
	require.NoError(t, err)
	keyA := swgateway.Key{AccountID: account.ID(), RegistrationID: a}
	keyB := swgateway.Key{AccountID: account.ID(), RegistrationID: b}
	reader := newSIWCSocketReader(ctx, conn, new(atomic.Bool), new(siwcSocketActivity), func() (bool, time.Duration) { return false, 0 }, nil, keyA)
	t.Cleanup(reader.close)
	for _, key := range []swgateway.Key{keyB, keyA} {
		require.NoError(t, reader.begin(key))
		require.NoError(t, conn.Write(ctx, ws.MessageText, []byte("{}")))
		for range 2 {
			_, err = reader.read(ctx)
			require.NoError(t, err)
		}
	}
	rows := map[swgateway.Key]swgateway.Observation{}
	timeout := time.After(20 * time.Second)
	for len(rows) < 2 {
		select {
		case batch := <-samples:
			for _, row := range batch {
				rows[row.Key] = row
			}
		case <-timeout:
			t.Fatalf("missing observations %v", rows)
		}
	}
	require.Len(t, rows, 2)
	require.Equal(t, 11, rows[keyA].ServerNumber)
	require.Equal(t, "http", rows[keyA].Transport)
	require.Equal(t, 43, rows[keyB].ServerNumber)
	require.Equal(t, "websocket", rows[keyB].Transport)
}
