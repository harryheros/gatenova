package agent

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"gatenova/internal/config"
)

func TestRouteConfirmationAgreement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := newDry(t)
		c := a.State().Running.Clone()
		c.Routes = []config.Route{{ID: "office", Enabled: true, Destination: "10.20.0.0/16", Gateway: "192.168.1.3"}}
		if err := a.SetCandidate(c); err != nil {
			t.Fatal(err)
		}
		if !a.State().NeedsConfirm {
			t.Error("state omitted confirmation")
		}
		raw, _ := json.Marshal(c)
		body, _ := json.Marshal(map[string]string{"data": string(raw)})
		rr := httptest.NewRecorder()
		a.Handler().ServeHTTP(rr, httptest.NewRequest("POST", "/v1/system/backup/preview", bytes.NewReader(body)))
		var preview struct {
			Confirm bool `json:"needs_confirm"`
		}
		if rr.Code != 200 || json.Unmarshal(rr.Body.Bytes(), &preview) != nil || !preview.Confirm {
			t.Errorf("preview: %s", rr.Body.String())
		}
		res, err := a.Apply()
		if err != nil || res.Confirm == nil {
			t.Fatalf("apply: %v %v", res, err)
		}
		if err := a.Revert(); err != nil || len(a.State().Running.Routes) != 0 {
			t.Fatalf("rollback: %v", err)
		}
		synctest.Wait()
	})
}
