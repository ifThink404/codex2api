package database

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestUsageBurstQueueOwnsBatchesAndReleasesConsumedStrings(t *testing.T) {
	original := make([]usageLogEntry, 1000)
	for i := range original {
		original[i] = usageLogEntry{AccountID: int64(i + 1), RequestDiagnostics: "retained-diagnostic"}
	}
	db := &DB{logBuf: original}
	backingBytes := db.PerformanceUsageMemory().SliceCapacityBytes
	first, remaining := db.takeUsageLogBatch(200)
	require.Equal(t, backingBytes, db.PerformanceUsageMemory().SliceCapacityBytes)
	require.Equal(t, 800, remaining)
	require.Equal(t, int64(1), first[0].AccountID)
	for _, entry := range original[:200] {
		require.Empty(t, entry.RequestDiagnostics)
	}
	first[0].RequestDiagnostics = "private writer copy"
	require.Empty(t, original[0].RequestDiagnostics)
	for next := int64(201); ; {
		batch, _ := db.takeUsageLogBatch(200)
		if len(batch) == 0 {
			break
		}
		for _, entry := range batch {
			require.Equal(t, next, entry.AccountID)
			next++
		}
	}
	require.Empty(t, db.logBuf)
	require.Equal(t, 200, cap(db.logBuf), "a drained burst must release its large backing array")
	require.Equal(t, "private writer copy", first[0].RequestDiagnostics)
}

func TestUsageClampedTextDoesNotPinLargeOriginalString(t *testing.T) {
	input := strings.Repeat("大段诊断", 128<<10)
	got := clampUsageLogText(input, 21)
	require.Equal(t, string([]rune(input)[:21]), got)
	if unsafe.StringData(got) == unsafe.StringData(input) {
		t.Fatal("a short queued field still retains its large original string")
	}
}

func TestUsageBurstOverflowReleasesOldPayloadAndKeepsNewestAccounting(t *testing.T) {
	original := make([]usageLogEntry, usageLogBufferHardLimit+3)
	for i := range original {
		original[i] = usageLogEntry{AccountID: int64(i + 1), RequestDiagnostics: "large payload", UserBilled: 1}
	}
	db := &DB{logBuf: original}
	db.logMu.Lock()
	db.trimUsageLogBufferLocked()
	db.logMu.Unlock()
	require.Equal(t, usageLogBufferHardLimit, len(db.logBuf))
	require.Equal(t, int64(4), db.logBuf[0].AccountID)
	require.EqualValues(t, 3, db.usageLogDropped)
	for _, entry := range original[:3] {
		require.Empty(t, entry.RequestDiagnostics)
		require.Zero(t, entry.UserBilled)
	}
	for _, entry := range db.logBuf {
		require.Equal(t, float64(1), entry.UserBilled)
	}
}
