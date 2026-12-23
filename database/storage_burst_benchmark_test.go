package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"testing"
)

type burstDiscardSQL struct{}

func (burstDiscardSQL) ExecContext(context.Context, string, ...interface{}) (sql.Result, error) {
	return driver.RowsAffected(1), nil
}

// Isolate queue-drain amplification from the SQL/network time. One operation
// drains an entire burst in the same batch sizes used by the real flusher.
func BenchmarkUsageBurstQueueDrain(b *testing.B) {
	for _, count := range []int{200, 20000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				db := &DB{logBuf: make([]usageLogEntry, count)}
				for {
					batch, _ := db.takeUsageLogBatch(200)
					if len(batch) == 0 {
						break
					}
				}
			}
		})
	}
}

// Measures construction/argument boxing only, not PostgreSQL execution.
func BenchmarkUsageBurstSQLPreparation(b *testing.B) {
	for _, count := range []int{50, 500} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			batch := make([]usageLogEntry, count)
			for i := range batch {
				batch[i] = usageLogEntry{Model: "burst-model", Endpoint: "/v1/responses", StatusCode: 200, StoreUsageLog: true}
			}
			db := &DB{}
			b.ReportAllocs()
			for b.Loop() {
				if err := db.batchInsertLogsChunk(context.Background(), burstDiscardSQL{}, batch); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
