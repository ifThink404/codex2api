package proxy

import (
	"reflect"
	"sync"
	"testing"

	"github.com/codex2api/database"
)

func TestRuntimeSettingsSnapshotPolicyOwnership(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	input := DefaultRuntimeSettings()
	input.FirstTokenMode = " loose "
	input.StreamFlushIntervalMS = 0
	input.CodexUserAgentConfig = "invalid json"
	input.ContinuousRetryPolicy = database.ContinuousRetryPolicy{Enabled: true, Categories: []string{"5xx", "stream", "5xx"}, StatusCodes: []int{503, 503}, ErrorCodes: []string{" EXAMPLE_ERROR "}, MaxDurationSeconds: 9999}
	want := NormalizeRuntimeSettings(input)
	returned := ApplyRuntimeSettings(input)
	if !reflect.DeepEqual(returned, want) || !reflect.DeepEqual(CurrentRuntimeSettings(), want) {
		t.Fatal("published settings differ from normalized settings")
	}
	input.ContinuousRetryPolicy.Categories[0] = "input_mutation"
	returned.ContinuousRetryPolicy.Categories[0] = "return_mutation"
	returned.ContinuousRetryPolicy.StatusCodes[0] = 400
	returned.ContinuousRetryPolicy.ErrorCodes[0] = "changed"
	read := CurrentRuntimeSettings()
	read.ContinuousRetryPolicy.Categories[0] = "read_mutation"
	read.ContinuousRetryPolicy.StatusCodes[0] = 401
	read.ContinuousRetryPolicy.ErrorCodes[0] = "read_changed"
	if !reflect.DeepEqual(CurrentRuntimeSettings(), want) {
		t.Fatal("caller-owned slices mutated published settings")
	}
	var callbackCopy RuntimeSettings
	updated := UpdateRuntimeSettings(func(next RuntimeSettings) RuntimeSettings {
		next.ContinuousRetryPolicy.StatusCodes[0] = 504
		callbackCopy = next
		if !reflect.DeepEqual(CurrentRuntimeSettings(), want) {
			t.Error("update callback changed shared settings before publication")
		}
		return next
	})
	want.ContinuousRetryPolicy.StatusCodes[0] = 504
	callbackCopy.ContinuousRetryPolicy.StatusCodes[0] = 502
	updated.ContinuousRetryPolicy.StatusCodes[0] = 429
	if !reflect.DeepEqual(CurrentRuntimeSettings(), want) {
		t.Fatal("update callback/return value retained a mutable published slice")
	}
}

func TestRuntimeSettingsConcurrentPublication(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	first, second := DefaultRuntimeSettings(), DefaultRuntimeSettings()
	first.FirstTokenMode, first.StreamFlushIntervalMS = FirstTokenModeStrict, 11
	second.FirstTokenMode, second.StreamFlushIntervalMS = FirstTokenModeLoose, 22
	ApplyRuntimeSettings(first)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			for j := 0; j < 500; j++ {
				got := CurrentRuntimeSettings()
				if !(got.FirstTokenMode == FirstTokenModeStrict && got.StreamFlushIntervalMS == 11 || got.FirstTokenMode == FirstTokenModeLoose && got.StreamFlushIntervalMS == 22) {
					t.Error("reader observed a partially updated snapshot")
					return
				}
				got.ContinuousRetryPolicy.Categories[0] = "reader_private_change"
			}
		})
	}
	for i := 0; i < 40; i++ {
		if i%2 == 0 {
			ApplyRuntimeSettings(second)
		} else {
			ApplyRuntimeSettings(first)
		}
	}
	wg.Wait()
	if !reflect.DeepEqual(CurrentRuntimeSettings(), NormalizeRuntimeSettings(first)) {
		t.Fatal("readers changed the final published snapshot")
	}
}

func TestRuntimeSettingsStreamReadsAllocateNothing(t *testing.T) {
	previous := CurrentRuntimeSettings()
	t.Cleanup(func() { ApplyRuntimeSettings(previous) })
	ApplyRuntimeSettings(DefaultRuntimeSettings())
	if allocations := testing.AllocsPerRun(100, func() {
		_ = currentFirstTokenMode()
		_ = currentFirstTokenTimeout()
		_ = currentStreamFlushInterval()
		_, _ = codexContinueThinkingSettings()
	}); allocations != 0 {
		t.Fatalf("hot scalar reads allocate: %v", allocations)
	}
}
