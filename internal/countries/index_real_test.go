package countries

import (
	"bytes"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"
)

// With a real file of lists (GATENOVA_COUNTRIES), the index is built fast
// enough for the first look at the log, and small.
func TestIndexRealLists(t *testing.T) {
	path := os.Getenv("GATENOVA_COUNTRIES")
	if path == "" {
		t.Skip("set GATENOVA_COUNTRIES to a countries.txt.gz")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	l, err := Read(bytes.NewReader(b), nil)
	if err != nil {
		t.Fatal(err)
	}
	x := NewIndex(l)
	took := time.Since(start)
	l = nil
	runtime.GC()
	runtime.ReadMemStats(&after)
	t.Logf("%d ranges in %v, %.1f MiB kept", x.Len(), took, float64(after.HeapAlloc-before.HeapAlloc)/(1<<20))
	for addr, want := range map[string]string{"89.248.165.50": "NL", "61.177.172.10": "CN", "162.142.125.10": "US"} {
		if got := x.Lookup(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}
