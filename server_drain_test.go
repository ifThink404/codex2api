package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestForcedHTTPShutdownWaitsForAcceptedAccounting(t *testing.T) {
	accepted := make(chan struct{})
	finish := make(chan struct{})
	finished := make(chan struct{})
	handler := &drainingHTTPHandler{handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(accepted)
		<-finish
		close(finished)
	})}
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil))
	<-accepted
	expired, cancel := context.WithCancel(t.Context())
	cancel()
	if err := handler.wait(expired); err != context.Canceled {
		t.Fatalf("wait before accounting finished = %v", err)
	}
	rejected := httptest.NewRecorder()
	handler.ServeHTTP(rejected, httptest.NewRequest(http.MethodPost, "/", nil))
	if rejected.Code != http.StatusServiceUnavailable {
		t.Fatalf("new admission during drain = %d", rejected.Code)
	}
	close(finish)
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if err := handler.wait(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
	default:
		t.Fatal("drain returned before accepted accounting finished")
	}
}
