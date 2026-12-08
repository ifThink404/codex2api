package proxy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

func originalSessionMetadataRead(body []byte) sessionGraphBodyMetadata {
	if len(body) == 0 || !gjson.ValidBytes(body) {
		return sessionGraphBodyMetadata{}
	}
	value := sessionGraphBodyMetadata{validated: true, client: gjson.GetBytes(body, "client_metadata"), frame: strings.EqualFold(strings.TrimSpace(gjson.GetBytes(body, "type").String()), "response.create")}
	if value.frame {
		value.nested = gjson.GetBytes(body, "response.client_metadata")
	}
	return value
}

func checkSessionMetadataReader(t *testing.T, body []byte) {
	t.Helper()
	want := collectCodexSessionGraphMetadata(nil, originalSessionMetadataRead(body))
	got := collectCodexSessionGraphMetadata(nil, readSessionGraphBodyMetadata(body))
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("metadata reader changed identity/classification signals: want %+v; got %+v", want, got)
	}
}

func TestSessionMetadataReaderPreservesCarrierPrecedence(t *testing.T) {
	for _, raw := range []string{
		`{}`, `[]`, `null`, `true`, `"text"`, `{}null`, "\v{}", "{}\u00a0",
		`{"client_metadata":null,"client_metadata":{"thread_id":"second"}}`,
		`{"client_metadata":{"thread_id":"first"},"client_metadat\u0061":{"thread_id":"second"}}`,
		`{"type":" RESPONSE.CREATE ","response":{"client_metadata":{"thread_id":"nested","request_kind":"memory"}},"client_metadata":{"thread_id":"first"}}`,
		`{"type":"message","type":"response.create","response":{"client_metadata":{"thread_id":"nested"}}}`,
		`{"type":"response.create","response":null,"response":{"client_metadata":{"thread_id":"second"}}}`,
		`{"type":"response.create","response":{"client_metadata":"{\"thread_id\":\"nested\"}"}}`,
		`{"input":"` + strings.Repeat("opaque text ", 200000) + `","client_metadata":{"session_id":"` + testRootSessionA + `","thread_id":"` + testRootSessionA + `"}}`,
	} {
		checkSessionMetadataReader(t, []byte(raw))
	}
}

func FuzzSessionMetadataReader(f *testing.F) {
	for _, raw := range []string{`{}`, `{"type":"response.create","response":{"client_metadata":{"thread_id":"x"}}}`, `{"client_metadata":null,"client_metadata":{"session_id":"x"}}`, `{"client_metadat\u0061":{"request_kind":"turn"}}`} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) <= 1<<20 {
			checkSessionMetadataReader(t, body)
		}
	})
}
