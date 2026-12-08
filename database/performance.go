package database

import "reflect"

type QueueMemorySnapshot struct {
	Available            bool   `json:"available"`
	Items                int    `json:"items"`
	SampledItems         int    `json:"sampled_items"`
	SliceCapacityBytes   uint64 `json:"slice_capacity_bytes"`
	SampledStringBytes   uint64 `json:"sampled_string_bytes"`
	EstimatedStringBytes uint64 `json:"estimated_string_bytes"`
	Partial              bool   `json:"partial"`
}

var usageLogStringFields = func() []int {
	typ := reflect.TypeOf(usageLogEntry{})
	var fields []int
	for i := range typ.NumField() {
		if typ.Field(i).Type.Kind() == reflect.String {
			fields = append(fields, i)
		}
	}
	return fields
}()

// Sample string lengths only, never stringify entries or inspect their content.
// At most 64 fixed-size structs under TryLock, independent of payload lengths.
// Estimates are logical string bytes, not unique backing allocations or RSS.
func (db *DB) PerformanceUsageMemory() QueueMemorySnapshot {
	if db == nil || !db.logMu.TryLock() {
		return QueueMemorySnapshot{Partial: true}
	}
	defer db.logMu.Unlock()
	out := QueueMemorySnapshot{Available: true, Items: len(db.logBuf), SampledItems: min(64, len(db.logBuf)), SliceCapacityBytes: uint64(max(cap(db.logBuf), db.logBufBackingCapacity)) * uint64(reflect.TypeOf(usageLogEntry{}).Size()), Partial: len(db.logBuf) > 64}
	for i := range out.SampledItems {
		v := reflect.ValueOf(&db.logBuf[i*len(db.logBuf)/out.SampledItems]).Elem()
		for _, field := range usageLogStringFields {
			out.SampledStringBytes += uint64(v.Field(field).Len())
		}
	}
	if out.SampledItems > 0 {
		out.EstimatedStringBytes = out.SampledStringBytes * uint64(out.Items) / uint64(out.SampledItems)
	}
	return out
}

// PerformanceUsageQueue reads counters only, never retained request data.
// A busy queue is reported as unavailable instead of delaying its writer.
func (db *DB) PerformanceUsageQueue() (mode string, pending, capacity int, ok bool) {
	if db == nil {
		return "unavailable", 0, 0, false
	}
	mode = db.GetUsageLogMode()
	if !db.logMu.TryLock() {
		return mode, 0, usageLogBufferHardLimit, false
	}
	pending = len(db.logBuf)
	db.logMu.Unlock()
	return mode, pending, usageLogBufferHardLimit, true
}
