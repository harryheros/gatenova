package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStatusRecorderKeepsCode(t *testing.T) {
	w := httptest.NewRecorder()
	rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
	http.Error(rec, "nope", http.StatusConflict)
	if rec.code != http.StatusConflict || w.Code != http.StatusConflict {
		t.Fatalf("code = %d / %d", rec.code, w.Code)
	}
	if err := http.NewResponseController(rec).Flush(); err != nil {
		t.Fatalf("flush through the recorder: %v", err)
	}
}
