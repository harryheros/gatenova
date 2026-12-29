package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDeviceMetaNormalizeValidateDiff(t *testing.T) {
	base := Default(nil)
	next := base.Clone()
	next.Devices = []DeviceMeta{
		{MAC: "AA:BB:CC:DD:EE:01", Name: "  Living Room Apple TV  ", Category: "TV", Notes: "  HDMI 1  "},
		{MAC: "aa:bb:cc:dd:ee:02", Name: "   ", Category: "", Notes: ""}, // dropped on normalize
	}
	next.Normalize()
	if err := next.Validate(); err != nil {
		t.Fatalf("valid device meta failed validation: %v", err)
	}
	if len(next.Devices) != 1 {
		t.Fatalf("expected empty device meta dropped, got %d", len(next.Devices))
	}
	if next.Devices[0].MAC != "aa:bb:cc:dd:ee:01" || next.Devices[0].Name != "Living Room Apple TV" || next.Devices[0].Category != "tv" || next.Devices[0].Notes != "HDMI 1" {
		t.Fatalf("unexpected normalized device meta: %+v", next.Devices[0])
	}
	if got := next.FindDeviceMeta("AA:BB:CC:DD:EE:01"); got == nil || got.Name != "Living Room Apple TV" {
		t.Fatalf("FindDeviceMeta failed: %+v", got)
	}

	changes := Diff(base, next)
	if len(changes) != 1 || changes[0].Section != "device" {
		t.Fatalf("unexpected diff for device meta: %+v", changes)
	}
	if NeedsConfirm(changes) {
		t.Fatalf("device metadata changes should never require confirmation")
	}

	// Empty devices must omit top-level JSON key cleanly for v1.4.1 compatibility.
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	if _, exists := top["devices"]; exists {
		t.Fatalf("default config should omit top-level empty devices field: %s", string(raw))
	}
}

func TestDeviceMetaValidationRejectsBadInput(t *testing.T) {
	c := Default(nil)
	c.Devices = []DeviceMeta{
		{MAC: "not-a-mac", Name: "Bad MAC"},
		{MAC: "01:00:5e:00:00:01", Name: "Multicast MAC"},
		{MAC: "aa:bb:cc:dd:ee:01", Name: "First", Category: "invalid-cat"},
		{MAC: "aa:bb:cc:dd:ee:01", Name: "Duplicate\nLine", Notes: strings.Repeat("x", maxDeviceNotesRunes+1)},
	}
	err := c.Validate()
	if err == nil {
		t.Fatal("expected validation errors, got nil")
	}
	msg := err.Error()
	for _, want := range []string{"devices[0].mac", "devices[1].mac", "devices[2].category", "devices[3].mac", "devices[3].name", "devices[3].notes"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing expected validation path %q in %q", want, msg)
		}
	}
}
