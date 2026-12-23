package proxy

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResponseCacheNormalizationReuseOwnershipAndEviction(t *testing.T) {
	cfg := defaultResponseCacheConfig()
	resetResponseCacheStateForTest(cfg)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	raw := []json.RawMessage{json.RawMessage(`{"text":"\u003cbody\u003e"}`)}
	setResponseCache("owner", "first", raw)
	setResponseCache("owner", "second", raw)
	require.EqualValues(t, 1, GetResponseCacheStats().NormalizationReuses)
	require.EqualValues(t, len(raw[0]), GetResponseCacheStats().NormalizationReuseBytes)
	private, admitted, _ := admitResponseCache(responseCacheStoreKey("owner", "third"), raw)
	require.True(t, admitted)
	private[0][0] = '['
	require.Equal(t, `{"text":"<body>"}`, string(getResponseCache("owner", "first")[0]))
	require.Equal(t, responseCacheLookupMiss, getResponseCacheResult("other", "first").Kind)
	borrowed := getResponseCacheForReplay("owner", "first").Items
	cfg.maxEntries = 0
	configureResponseCacheForTest(cfg)
	respCache.mu.RLock()
	aliases := len(respCache.normalizationAliases)
	respCache.mu.RUnlock()
	require.Zero(t, aliases)
	require.Zero(t, GetResponseCacheStats().SharedPayloadBytes)
	require.Equal(t, `{"text":"<body>"}`, string(borrowed[0]))
}

func TestFreshNormalizedCacheBodyStaysPrivate(t *testing.T) {
	cfg := defaultResponseCacheConfig()
	resetResponseCacheStateForTest(cfg)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	wire := []json.RawMessage{json.RawMessage(`{"text":"\u003c"}`)}
	prepared := respCache.prepareResponseContext("owner|probe", wire, cfg)
	require.True(t, prepared.sharesBodies)
	require.Same(t, &prepared.items[0][0], &prepared.blobs[0].body[0])
	mutable, admitted, _ := admitResponseCache("owner|stored", wire)
	require.True(t, admitted)
	mutable[0][0] = '['
	wire[0][0] = '['
	require.Equal(t, `{"text":"<"}`, string(getResponseCacheForReplay("owner", "stored").Items[0]))
}

func TestResponseCacheNormalizationAliasesBoundedAndCollisionChecked(t *testing.T) {
	cfg := defaultResponseCacheConfig()
	cfg.maxEntries = 8
	resetResponseCacheStateForTest(cfg)
	t.Cleanup(func() { resetResponseCacheStateForTest(defaultResponseCacheConfig()) })
	for index, raw := range []string{`{"s":"\u003c\u003e"}`, `{"s":"\u003C\u003e"}`, `{"s":"\u003c\u003E"}`, `{"s":"\u003C\u003E"}`} {
		setResponseCache("owner", string(rune('a'+index)), []json.RawMessage{json.RawMessage(raw)})
	}
	respCache.mu.Lock()
	itemCount, aliasCount := len(respCache.sharedItems), len(respCache.normalizationAliases)
	var blob *sharedResponseContextItem
	for _, value := range respCache.sharedItems {
		blob = value
	}
	respCache.mu.Unlock()
	require.Equal(t, 1, itemCount)
	require.LessOrEqual(t, aliasCount, 2)
	require.NotNil(t, blob)
	respCache.mu.Lock()
	wrong := json.RawMessage(`{"s":"\u003cDIFFERENT\u003e"}`)
	wrongHash := sha256.Sum256(wrong)
	oldAlias := blob.aliases.keys[0]
	delete(respCache.normalizationAliases, oldAlias)
	blob.aliases.keys[0] = wrongHash
	respCache.normalizationAliases[wrongHash] = blob
	respCache.mu.Unlock()
	setResponseCache("owner", "collision", []json.RawMessage{wrong})
	require.Equal(t, `{"s":"<DIFFERENT>"}`, string(getResponseCache("owner", "collision")[0]))
	require.Equal(t, `{"s":"<>"}`, string(getResponseCache("owner", "a")[0]))
	cfg.maxEntries = 0
	configureResponseCacheForTest(cfg)
	respCache.mu.RLock()
	aliases := len(respCache.normalizationAliases)
	respCache.mu.RUnlock()
	require.Zero(t, aliases)
}
