package agent

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"gatenova/internal/config"
	"gatenova/internal/gen"
)

func TestDNSActivityAttributionLeaseReassignmentAndReset(t *testing.T) {
	cfg := config.Default(nil)
	cfg.DNS.Filter.Enabled = true
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	started := t0.Add(-1 * time.Hour)
	tracker := newDNSActivityTrackerAt(started)

	devA := Device{MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.1.50", LAN: "lan", Online: true, State: DeviceActive}
	devB := Device{MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.1.50", LAN: "lan", Online: true, State: DeviceActive}

	// 1. Device A owns 192.168.1.50 and accrues queries + blocked domains.
	raw1 := &dnsnovaClientsResponse{
		On: true,
		Clients: []dnsnovaClientRecord{{
			Client:       "192.168.1.50",
			Group:        "lan",
			Queries:      120,
			Blocked:      9,
			BlockedCNAME: 2,
			LastSeen:     t0,
			TopBlocked: []dnsnovaDomainCount{
				{Name: "tracker.old.example", Count: 6},
				{Name: "ads.old.example", Count: 3},
			},
		}},
	}
	gotA := tracker.ForDevice(t0, cfg, []Device{devA}, devA.MAC, "lan", started, raw1)
	if !gotA.Available || gotA.Queries != 120 || gotA.Blocked != 9 || gotA.BlockedCNAME != 2 || len(gotA.TopBlocked) != 2 {
		t.Fatalf("unexpected Device A activity: %+v", gotA)
	}

	// 2. Lease gap: Device A leaves (IP temporarily unowned), then Device B takes 192.168.1.50.
	t1 := t0.Add(5 * time.Minute)
	tracker.Observe(t1, cfg, nil, started, raw1)
	t2 := t1.Add(2 * time.Minute)
	gotB0 := tracker.ForDevice(t2, cfg, []Device{devB}, devB.MAC, "lan", started, raw1)
	if !gotB0.Available || gotB0.Queries != 0 || gotB0.Blocked != 0 || len(gotB0.TopBlocked) != 0 {
		t.Fatalf("Device B inherited previous device activity after gap: %+v", gotB0)
	}

	// 3. Transient Clients() failure (nil) MUST NOT corrupt saved baselines!
	gotErr := tracker.ForDevice(t2.Add(30*time.Second), cfg, []Device{devB}, devB.MAC, "lan", started, nil)
	if gotErr.Available {
		t.Fatalf("expected unavailable on transient nil Clients() response")
	}

	// 4. Rolling 24h counter decay (raw.Queries drops from 120 -> 100) MUST re-baseline to raw, NOT 0!
	t2b := t2.Add(1 * time.Minute)
	rawDecay := &dnsnovaClientsResponse{
		On: true,
		Clients: []dnsnovaClientRecord{{
			Client:   "192.168.1.50",
			Group:    "lan",
			Queries:  100,
			Blocked:  7,
			LastSeen: t2b,
			TopBlocked: []dnsnovaDomainCount{
				{Name: "tracker.old.example", Count: 5},
				{Name: "hidden-promoted.old.example", Count: 2},
			},
		}},
	}
	gotBDecay := tracker.ForDevice(t2b, cfg, []Device{devB}, devB.MAC, "lan", started, rawDecay)
	if !gotBDecay.Available || gotBDecay.Queries != 0 || gotBDecay.Blocked != 0 || len(gotBDecay.TopBlocked) != 0 {
		t.Fatalf("rolling decay leaked Device A activity to Device B: %+v", gotBDecay)
	}

	// 5. Device B generates new traffic; delta counts reflect ONLY Device B, and
	// TopBlocked is suppressed safely while IP carries prior-owner blocked baseline.
	t3 := t2b.Add(3 * time.Minute)
	raw2 := &dnsnovaClientsResponse{
		On: true,
		Clients: []dnsnovaClientRecord{{
			Client:       "192.168.1.50",
			Group:        "lan",
			Queries:      115,
			Blocked:      9,
			BlockedCNAME: 1,
			LastSeen:     t3,
			TopBlocked: []dnsnovaDomainCount{
				{Name: "tracker.old.example", Count: 5},
				{Name: "metrics.new.example", Count: 2},
			},
		}},
	}
	gotB1 := tracker.ForDevice(t3, cfg, []Device{devB}, devB.MAC, "lan", started, raw2)
	if !gotB1.Available || gotB1.Queries != 15 || gotB1.Blocked != 2 {
		t.Fatalf("unexpected Device B delta counters: %+v", gotB1)
	}
	if len(gotB1.TopBlocked) != 0 {
		t.Fatalf("TopBlocked must be suppressed while prior-owner blocked baseline > 0: %+v", gotB1.TopBlocked)
	}

	// 6. Resolver restart resets baselines cleanly and restores clean TopBlocked.
	started2 := t3.Add(1 * time.Minute)
	raw3 := &dnsnovaClientsResponse{
		On: true,
		Clients: []dnsnovaClientRecord{{
			Client:     "192.168.1.50",
			Queries:    7,
			Blocked:    1,
			LastSeen:   started2.Add(30 * time.Second),
			TopBlocked: []dnsnovaDomainCount{{Name: "after-restart.example", Count: 1}},
		}},
	}
	gotB3 := tracker.ForDevice(started2.Add(30*time.Second), cfg, []Device{devB}, devB.MAC, "lan", started2, raw3)
	if !gotB3.Available || gotB3.Queries != 7 || gotB3.Blocked != 1 || len(gotB3.TopBlocked) != 1 || gotB3.TopBlocked[0].Name != "after-restart.example" {
		t.Fatalf("resolver restart reset failed: %+v", gotB3)
	}
}

func TestDNSActivityAmbiguousIPARPConflictAndIPv6PartialCoverage(t *testing.T) {
	cfg := config.Default(nil)
	cfg.LANs[0].IPv6.Enabled = true
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	started := now.Add(-time.Hour)
	tracker := newDNSActivityTrackerAt(started)

	// Duplicate IPv4 across two MACs -> must refuse attribution.
	d1 := Device{MAC: "aa:bb:cc:dd:ee:11", IP: "192.168.1.60", LAN: "lan", Online: true, State: DeviceActive}
	d2 := Device{MAC: "aa:bb:cc:dd:ee:12", IP: "192.168.1.60", LAN: "lan", Online: true, State: DeviceActive}
	raw := &dnsnovaClientsResponse{
		On: true,
		Clients: []dnsnovaClientRecord{
			{Client: "192.168.1.60", Queries: 40, Blocked: 5, LastSeen: now},
			{Client: "192.168.1.61", Queries: 25, Blocked: 3, LastSeen: now},
			{Client: "2001:db8:4a1::/64", Queries: 90, Blocked: 12, LastSeen: now},
		},
	}
	gotDup := tracker.ForDevice(now, cfg, []Device{d1, d2}, d1.MAC, "lan", started, raw)
	if gotDup.Available || !strings.Contains(strings.ToLower(gotDup.Reason), "multiple") {
		t.Fatalf("expected duplicate IP refusal, got %+v", gotDup)
	}

	// ARP neighbor conflict (offline static lease MAC differs from live ARP MAC) -> must refuse attribution.
	dStatic := Device{MAC: "aa:bb:cc:dd:ee:14", IP: "192.168.1.61", LAN: "lan", Static: true, Online: false, State: DeviceOffline}
	neigh := map[string][]string{"192.168.1.61": {"aa:bb:cc:dd:ee:99"}}
	gotARP := tracker.ForDeviceWithNeighbors(now, cfg, []Device{dStatic}, neigh, dStatic.MAC, "lan", started, raw)
	if gotARP.Available {
		t.Fatalf("expected ARP conflict refusal, got %+v", gotARP)
	}

	// IPv6-only device must NEVER receive the shared /64 bucket and must flag partial coverage.
	v6Only := Device{
		MAC:    "aa:bb:cc:dd:ee:13",
		IP:     "",
		IPv6:   []string{"2001:db8:4a1::42"},
		LAN:    "lan",
		Online: true,
		State:  DeviceActive,
	}
	gotV6 := tracker.ForDevice(now, cfg, []Device{v6Only}, v6Only.MAC, "lan", started, raw)
	if gotV6.Available || gotV6.Queries != 0 || gotV6.Blocked != 0 || !gotV6.PartialCoverage {
		t.Fatalf("IPv6-only device must not receive /64 stats and must report partial coverage: %+v", gotV6)
	}
}

func TestDeviceMetadataNeverTouchesDNSOrHosts(t *testing.T) {
	base := config.Default(nil)
	next := base.Clone()
	next.Devices = []config.DeviceMeta{{
		MAC:      "aa:bb:cc:dd:ee:99",
		Name:     "Living Room TV",
		Category: "tv",
		Notes:    "Ethernet port 3",
	}}
	next.Normalize()
	if err := next.Validate(); err != nil {
		t.Fatal(err)
	}

	a, err := gen.Render(base)
	if err != nil {
		t.Fatal(err)
	}
	b, err := gen.Render(next)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a.Components["dns"], b.Components["dns"]) || a.DNSRevName != b.DNSRevName {
		t.Fatalf("editing device metadata changed DNS component!")
	}
	if !reflect.DeepEqual(a.Components["hosts"], b.Components["hosts"]) {
		t.Fatalf("editing device metadata changed hosts component!")
	}
	if !reflect.DeepEqual(a.Components["dhcp"], b.Components["dhcp"]) {
		t.Fatalf("editing device metadata changed DHCP component!")
	}
	for comp, files := range b.Components {
		for _, f := range files {
			if strings.Contains(f.Content, "Living Room TV") {
				t.Fatalf("custom device label leaked into generated system file %s (%s)", f.Path, comp)
			}
		}
	}
}

func TestDeviceDNSEndpointValidation(t *testing.T) {
	a, _ := newDry(t)
	h := a.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/devices/dns?mac=not-a-mac", nil))
	if rec.Code != 400 {
		t.Fatalf("expected 400 for invalid mac, got %d", rec.Code)
	}

	devs := a.DevicesWithUsage()
	if len(devs) == 0 {
		t.Fatal("expected demo devices")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/devices/dns?mac="+devs[0].MAC+"&lan="+devs[0].LAN, nil))
	if rec.Code != 200 {
		t.Fatalf("expected 200 for valid device mac, got %d (%s)", rec.Code, rec.Body.String())
	}
	var out DeviceDNSActivity
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Available || out.ClientIP != devs[0].IP {
		t.Fatalf("unexpected dry-run device DNS activity: %+v", out)
	}
}
