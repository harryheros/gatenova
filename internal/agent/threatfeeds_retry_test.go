package agent

import (
	"testing"
	"time"
)

func TestThreatRetryDelayBacksOff(t *testing.T) {
	prev := time.Duration(0)
	for n := 1; n <= 5; n++ {
		d := threatRetryDelay(n)
		if d < prev || d > 12*time.Hour {
			t.Fatalf("delay %d = %v after %v", n, d, prev)
		}
		prev = d
	}
	if threatRetryDelay(1) > 10*time.Minute {
		t.Error("a router that booted before its WAN came up waits too long")
	}
	if threatFeedCache("https://a.example/x") == threatFeedCache("https://b.example/x") {
		t.Error("two feeds share a cache file")
	}
}
