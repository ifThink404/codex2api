package proxy

// Initial HTTP Responses preparation only. No request contents or additional
// clocks are collected: these are the existing phase-header measurements.
type responsesPreparationTiming struct {
	MiddlewareMS  int64 `json:"middleware_ms"`
	BodyReadMS    int64 `json:"body_read_ms"`
	ValidationMS  int64 `json:"validation_ms"`
	BodyPrepareMS int64 `json:"body_prepare_ms"`
	ScheduleMS    int64 `json:"schedule_ms"`
}
