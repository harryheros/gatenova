// Package config defines GateNova's single source of truth: one JSON
// document that describes the whole router. Everything else on the system
// (nftables rules, networkd units, dnsmasq, pppd, tc) is generated from it.
package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"sort"
	"strings"
)

// SchemaVersion is bumped whenever the on-disk format changes in a way
// that needs migration.
const SchemaVersion = 1

type Config struct {
	Schema       int           `json:"schema"`
	System       System        `json:"system"`
	WANs         []WAN         `json:"wans"`
	MultiWAN     MultiWAN      `json:"multiwan"`
	LANs         []LAN         `json:"lans"`
	DNS          DNS           `json:"dns"`
	Firewall     Firewall      `json:"firewall"`
	PortForwards []PortForward `json:"port_forwards"`
	Management   Management    `json:"management"`
	WireGuard    WireGuard     `json:"wireguard"`
	Routes       []Route       `json:"routes"`
	PolicyRoutes []PolicyRoute `json:"policy_routes"`
	DDNS         []DDNS        `json:"ddns"`
	UPnP         UPnP          `json:"upnp"`
	IPTV         IPTV          `json:"iptv"`
	Notify       Notify        `json:"notify"`
	Syslog       Syslog        `json:"syslog"`
	Update       Update        `json:"update"`
	HA           HA            `json:"ha"`
	Devices      []DeviceMeta  `json:"devices,omitempty"`
}

type System struct {
	Hostname string `json:"hostname"`
	Domain   string `json:"domain"`
	Timezone string `json:"timezone"`
	// FlowOffload enables the nftables software flowtable fast path.
	// Established connections skip the full forwarding path, which is the
	// single largest forwarding speed-up available in the kernel.
	FlowOffload bool `json:"flow_offload"`
}

type WANType string

const (
	WANDHCP   WANType = "dhcp"
	WANPPPoE  WANType = "pppoe"
	WANStatic WANType = "static"
)

type WAN struct {
	ID      string  `json:"id"`   // short stable id, e.g. "wan1"
	Name    string  `json:"name"` // display name, e.g. "Fiber"
	Device  string  `json:"device"`
	Type    WANType `json:"type"`
	Enabled bool    `json:"enabled"`
	MTU     int     `json:"mtu,omitempty"`
	MAC     string  `json:"mac,omitempty"` // optional MAC clone
	// VLAN is the 802.1Q tag the ISP expects on a DHCP or static line (0 =
	// untagged). PPPoE keeps its tag in PPPoE.VLAN, where versions before
	// 1.3.0 read it after a rollback from the boot menu.
	VLAN int `json:"vlan,omitempty"`

	PPPoE  *PPPoE  `json:"pppoe,omitempty"`
	Static *Static `json:"static,omitempty"`
	IPv6   WANIPv6 `json:"ipv6"`

	// Multi-WAN
	Priority int      `json:"priority"` // failover order, 1 = primary
	Weight   int      `json:"weight"`   // load-balance share
	Monitor  []string `json:"monitor"`  // hosts pinged for health checks

	QoS QoS `json:"qos"`

	// AllowPrivate lets new connections from private, shared (CGNAT) and
	// link-local source addresses in on this line. Off (the default), they
	// are dropped, except from the line's own network (a modem in front).
	AllowPrivate bool `json:"allow_private,omitempty"`
}

type PPPoE struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Service  string `json:"service,omitempty"`
	VLAN     int    `json:"vlan,omitempty"` // some ISPs require tagged PPPoE
}

type Static struct {
	Address string   `json:"address"` // CIDR, e.g. 203.0.113.10/24
	Gateway string   `json:"gateway"`
	DNS     []string `json:"dns"`
}

type WANIPv6 struct {
	Enabled bool `json:"enabled"`
	// PrefixHint is the delegated prefix length requested from the ISP (e.g. 56, 60, 64).
	PrefixHint int `json:"prefix_hint"`
}

type QoS struct {
	Enabled      bool `json:"enabled"`
	DownloadMbps int  `json:"download_mbps"`
	UploadMbps   int  `json:"upload_mbps"`
}

type MultiWANMode string

const (
	MWFailover MultiWANMode = "failover"
	MWBalance  MultiWANMode = "balance"
)

type MultiWAN struct {
	Mode MultiWANMode `json:"mode"`
	// Seconds between health probes and how many consecutive failures
	// mark a line as down.
	IntervalSec int `json:"interval_sec"`
	FailCount   int `json:"fail_count"`
}

// Network roles decide what a LAN may reach once its own firewall rules
// have had their say (rules are checked first, top to bottom).
const (
	RoleTrusted = "trusted" // everything, except guest networks
	RoleIoT     = "iot"     // the internet only; trusted networks may reach in
	RoleGuest   = "guest"   // the internet only; isolated from every other network
	RoleCustom  = "custom"  // only what its rules allow
)

type LAN struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"`
	// Untagged ports. More than one becomes a bridge. Empty for a VLAN.
	Devices []string `json:"devices"`
	// VLAN is an 802.1Q id (1-4094) carried on Parent, a port that may also
	// belong to an untagged LAN. 0 means untagged.
	VLAN    int     `json:"vlan,omitempty"`
	Parent  string  `json:"parent,omitempty"`
	Address string  `json:"address"` // router address in CIDR, e.g. 192.168.1.1/24
	DHCP    DHCP    `json:"dhcp"`
	IPv6    LANIPv6 `json:"ipv6"`
}

type DHCP struct {
	Enabled      bool          `json:"enabled"`
	Start        string        `json:"start"`
	End          string        `json:"end"`
	LeaseHours   int           `json:"lease_hours"`
	StaticLeases []StaticLease `json:"static_leases"`
	// DNS servers handed to the LAN's devices, by DHCP (IPv4) and in router
	// advertisements (IPv6). Empty: the router itself.
	DNS []string `json:"dns"`
	// Mode, when Enabled: "" hands out addresses from the range above,
	// DHCPRelay forwards the LAN's requests to the servers in Relay.
	Mode  string   `json:"mode,omitempty"`
	Relay []string `json:"relay,omitempty"`
	// Options are extra DHCP options handed out with every lease.
	Options []DHCPOption `json:"options,omitempty"`
}

// MaxDHCPDNS is how many DNS servers a LAN may hand out.
const MaxDHCPDNS = 4

// DNSServers splits the LAN's own DNS servers by family. Both empty when
// devices use the router.
func (d DHCP) DNSServers() (v4, v6 []string) {
	for _, s := range d.DNS {
		if a, err := netip.ParseAddr(s); err == nil {
			if a.Is4() {
				v4 = append(v4, a.String())
			} else {
				v6 = append(v6, a.String())
			}
		}
	}
	return v4, v6
}

type StaticLease struct {
	MAC  string `json:"mac"`
	IP   string `json:"ip"`
	Name string `json:"name"`
}

type LANIPv6 struct {
	Enabled  bool `json:"enabled"`
	SubnetID int  `json:"subnet_id"`
}

type DNS struct {
	// Upstream is where questions are sent: "auto" (the ISP's servers),
	// "custom" (Servers, unencrypted) or "encrypted". Preserved intact when
	// optional v2 features (Recursive, DoQ) are enabled so rolling back to
	// v1.4.1 keeps the user's prior choice cleanly.
	Upstream  string       `json:"upstream"`
	Servers   []string     `json:"servers"`
	Encrypted EncryptedDNS `json:"encrypted"`
	Filter    DNSFilter    `json:"filter"`
	// DNSSEC validates signatures and refuses forged answers.
	DNSSEC bool        `json:"dnssec"`
	Hosts  []HostEntry `json:"hosts"`

	// Additive v2.0.0 fields (SchemaVersion remains 1; ignored cleanly by v1.4.1).
	Recursive *RecursiveDNS `json:"recursive,omitempty"`
	DoQ       *DoQConfig    `json:"doq,omitempty"`
	Forward   []DNSForward  `json:"forward,omitempty"`
	Groups    []DNSGroup    `json:"groups,omitempty"`
	NOD       *NODConfig    `json:"nod,omitempty"`
}

type HostEntry struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}

type Firewall struct {
	Aliases []Alias `json:"aliases"`
	// Rules are evaluated per ingress interface, top to bottom, first match
	// wins. Interface is a LAN or WAN id.
	Rules []Rule `json:"rules"`
	// LogDefaultDrop records packets blocked by built-in policies (default
	// deny, WAN guard, zone isolation, and management port protection) with
	// a kernel rate limit. Defaults to true when omitted.
	LogDefaultDrop *bool `json:"log_default_drop,omitempty"`
	// Quarantined lists lowercase MAC addresses of LAN devices temporarily
	// blocked from forwarding traffic (internet and cross-LAN access).
	Quarantined []string `json:"quarantined,omitempty"`
	// ThreatFeeds automatically downloads and enforces external IP/CIDR
	// threat intelligence blocklists at the firewall layer.
	ThreatFeeds ThreatFeeds `json:"threat_feeds"`
	// Countries blocks connections by the country an address block is
	// registered in (IPNova's lists, see internal/countries).
	Countries Countries `json:"countries"`
}

type CountryMode string

const (
	CountryBlock CountryMode = "block" // the listed countries cannot connect in
	CountryAllow CountryMode = "allow" // only the listed countries can connect in
)

// Countries holds the country blocking settings.
type Countries struct {
	Enabled bool        `json:"enabled"`
	Mode    CountryMode `json:"mode"`
	// Codes are ISO 3166 country codes, two capital letters.
	Codes []string `json:"codes"`
	// Outbound also keeps LAN devices from reaching the listed countries
	// (block mode only).
	Outbound bool `json:"outbound"`
	// Update fetches new lists every week; without it the lists are the
	// ones built into the installed GateNova version.
	Update bool `json:"update"`
	// Mirror is a copy of IPNova's data branch to fetch from instead of
	// the default sources, for networks that cannot reach them.
	Mirror string `json:"mirror,omitempty"`
}

// ThreatFeeds holds settings for automated threat intelligence IP feeds.
type ThreatFeeds struct {
	Enabled     bool     `json:"enabled"`
	Malware     bool     `json:"malware"`
	Scanners    bool     `json:"scanners"`
	CustomLists []string `json:"custom_lists"`
	AllowedIPs  []string `json:"allowed_ips"`
}

// LogsDefaultDrop reports whether built-in firewall drops are logged.
func (f Firewall) LogsDefaultDrop() bool {
	return f.LogDefaultDrop == nil || *f.LogDefaultDrop
}

type AliasType string

const (
	AliasHosts AliasType = "hosts" // IPs or CIDRs
	AliasPorts AliasType = "ports" // ports or ranges
)

type Alias struct {
	Name        string    `json:"name"`
	Type        AliasType `json:"type"`
	Values      []string  `json:"values"`
	Description string    `json:"description"`
}

type Action string

const (
	ActPass   Action = "pass"
	ActBlock  Action = "block"
	ActReject Action = "reject"
)

type Rule struct {
	ID          string `json:"id"`
	Interface   string `json:"interface"`
	Enabled     bool   `json:"enabled"`
	Action      Action `json:"action"`
	Family      string `json:"family"`   // any | ipv4 | ipv6
	Protocol    string `json:"protocol"` // any | tcp | udp | tcp/udp | icmp
	Source      string `json:"source"`   // any | <iface>-net | alias:<name> | CIDR | IP
	Destination string `json:"destination"`
	DestPort    string `json:"dest_port"` // "" | 443 | 8000-8100 | alias:<name>
	Log         bool   `json:"log"`
	Description string `json:"description"`
	// Schedule, when set, limits the rule to certain times.
	Schedule *Schedule `json:"schedule,omitempty"`
}

// PortForward is the task-shaped way to expose a LAN service. A matching
// firewall pass rule is generated automatically and shown (read-only) in
// the WAN rule table.
type PortForward struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Enabled      bool   `json:"enabled"`
	WAN          string `json:"wan"`      // WAN id or "any"
	Protocol     string `json:"protocol"` // tcp | udp | tcp/udp
	ExternalPort string `json:"external_port"`
	InternalIP   string `json:"internal_ip"`
	InternalPort string `json:"internal_port"` // empty => same as external
	Source       string `json:"source"`        // any | CIDR | alias:<name>
	Reflection   bool   `json:"reflection"`    // NAT loopback for LAN clients
}

type Management struct {
	HTTPSPort int `json:"https_port"`
	// LANs from which the web UI is reachable. The anti-lockout rule always
	// keeps the first LAN reachable regardless of user rules.
	AllowLANs []string `json:"allow_lans"`
	// ConfirmSeconds is how long a risky change waits for the user to
	// confirm before it is rolled back automatically.
	ConfirmSeconds int `json:"confirm_seconds"`
	// SSH opens the console menu over SSH, on the same networks as the web
	// interface and never on a WAN. Off by default.
	SSH SSH `json:"ssh"`
}

// SSH is the optional SSH access. Administrator accounts sign in with
// their password (and two-step code) or with a public key added to their
// account; read-only accounts cannot.
type SSH struct {
	Enabled bool `json:"enabled"`
	Port    int  `json:"port"`
	// KeysOnly refuses passwords: public keys only.
	KeysOnly bool `json:"keys_only"`
}

// Load reads and decodes a config file (see Parse).
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes a saved config. Settings this version does not know are
// left out instead of failing: they come from a newer version, which the
// router ran before going back to this one from the boot menu, and the
// rest of the file is still good. Unknown reports them (for a warning).
// Settings sent through the API are decoded strictly instead.
func Parse(b []byte) (*Config, error) {
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("malformed config: %w", err)
	}
	c.Normalize()
	return &c, nil
}

// Unknown lists the settings in a saved config that this version does not
// know (the first one per object), as JSON paths.
func Unknown(b []byte) []string {
	var out []string
	var walk func(v reflect.Type, raw json.RawMessage, path string)
	walk = func(t reflect.Type, raw json.RawMessage, path string) {
		for t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		switch t.Kind() {
		case reflect.Struct:
			var m map[string]json.RawMessage
			if json.Unmarshal(raw, &m) != nil {
				return
			}
			known := map[string]reflect.StructField{}
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if name == "" {
					name = f.Name
				}
				if name != "-" {
					known[name] = f
				}
			}
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				f, ok := known[k]
				if !ok {
					out = append(out, strings.TrimPrefix(path+"."+k, "."))
					continue
				}
				walk(f.Type, m[k], path+"."+k)
			}
		case reflect.Slice:
			var items []json.RawMessage
			if json.Unmarshal(raw, &items) != nil {
				return
			}
			for i, it := range items {
				walk(t.Elem(), it, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(reflect.TypeOf(Config{}), b, "")
	return out
}

func (c *Config) Marshal() []byte {
	b, _ := json.MarshalIndent(c, "", "  ")
	return append(b, '\n')
}

func (c *Config) Clone() *Config {
	var out Config
	_ = json.Unmarshal(c.Marshal(), &out)
	return &out
}

// Normalize fills zero values with defaults so older or minimal files keep
// working. It never changes values the user has set.
func (c *Config) Normalize() {
	if c.Schema == 0 {
		c.Schema = SchemaVersion
	}
	if c.System.Hostname == "" {
		c.System.Hostname = "gatenova"
	}
	if c.System.Domain == "" {
		c.System.Domain = "lan"
	}
	if c.System.Timezone == "" {
		c.System.Timezone = "UTC"
	}
	if c.MultiWAN.Mode == "" {
		c.MultiWAN.Mode = MWFailover
	}
	if c.MultiWAN.IntervalSec <= 0 {
		c.MultiWAN.IntervalSec = 5
	}
	if c.MultiWAN.FailCount <= 0 {
		c.MultiWAN.FailCount = 3
	}
	for i := range c.WANs {
		w := &c.WANs[i]
		if w.Priority <= 0 {
			w.Priority = i + 1
		}
		if w.Weight <= 0 {
			w.Weight = 1
		}
		if len(w.Monitor) == 0 {
			w.Monitor = []string{"1.1.1.1", "8.8.8.8"}
		}
		if w.IPv6.PrefixHint == 0 {
			w.IPv6.PrefixHint = 56
		}
		// A PPPoE line's tag lives in its PPPoE settings (see WAN.VLAN).
		if w.Type == WANPPPoE && w.PPPoE != nil && w.VLAN != 0 {
			if w.PPPoE.VLAN == 0 {
				w.PPPoE.VLAN = w.VLAN
			}
			w.VLAN = 0
		}
	}
	for i := range c.LANs {
		if c.LANs[i].DHCP.LeaseHours <= 0 {
			c.LANs[i].DHCP.LeaseHours = 12
		}
		if c.LANs[i].Role == "" {
			c.LANs[i].Role = RoleTrusted
		}
		if c.LANs[i].Devices == nil {
			c.LANs[i].Devices = []string{}
		}
	}
	c.WireGuard.normalize()
	c.normalizeExtras()
	c.normalizeUpdate()
	c.normalizeNotify(c.Notify.MinOutageMinutes == 0 && c.Notify.Events == (NotifyEvents{}))
	if c.DNS.Upstream == "" {
		c.DNS.Upstream = DNSAuto
	}
	if c.DNS.Servers == nil {
		c.DNS.Servers = []string{}
	}
	if c.DNS.Hosts == nil {
		c.DNS.Hosts = []HostEntry{}
	}
	c.DNS.Encrypted.normalize()
	c.DNS.Filter.normalize()
	c.DNS.normalizeV2()
	c.normalizeDevices()
	for i := range c.Firewall.Rules {
		r := &c.Firewall.Rules[i]
		if r.Family == "" {
			r.Family = "any"
		}
		if r.Protocol == "" {
			r.Protocol = "any"
		}
		if r.Source == "" {
			r.Source = "any"
		}
		if r.Destination == "" {
			r.Destination = "any"
		}
	}
	for i := range c.PortForwards {
		p := &c.PortForwards[i]
		if p.WAN == "" {
			p.WAN = "any"
		}
		if p.Protocol == "" {
			p.Protocol = "tcp"
		}
		if p.Source == "" {
			p.Source = "any"
		}
	}
	if c.Management.HTTPSPort == 0 {
		c.Management.HTTPSPort = 443
	}
	if len(c.Management.AllowLANs) == 0 && len(c.LANs) > 0 {
		c.Management.AllowLANs = []string{c.LANs[0].ID}
	}
	if c.Management.SSH.Port == 0 {
		c.Management.SSH.Port = 22
	}
	if c.Management.ConfirmSeconds == 0 {
		c.Management.ConfirmSeconds = 60
	}
	if c.WANs == nil {
		c.WANs = []WAN{}
	}
	if c.LANs == nil {
		c.LANs = []LAN{}
	}
	if c.PortForwards == nil {
		c.PortForwards = []PortForward{}
	}
	if c.Firewall.Rules == nil {
		c.Firewall.Rules = []Rule{}
	}
	if c.Firewall.Aliases == nil {
		c.Firewall.Aliases = []Alias{}
	}
	if c.Firewall.LogDefaultDrop == nil {
		c.Firewall.LogDefaultDrop = boolPtr(true)
	}
	if c.Firewall.Quarantined == nil {
		c.Firewall.Quarantined = []string{}
	}
	seenQ := map[string]bool{}
	var cleanQ []string
	for _, mac := range c.Firewall.Quarantined {
		m := strings.ToLower(strings.TrimSpace(mac))
		if m == "" || seenQ[m] {
			continue
		}
		seenQ[m] = true
		cleanQ = append(cleanQ, m)
	}
	if cleanQ == nil {
		cleanQ = []string{}
	}
	c.Firewall.Quarantined = cleanQ
	c.Firewall.ThreatFeeds.normalize()
	c.Firewall.Countries.normalize()
	c.HA.normalize()
	fillLists(reflect.ValueOf(c).Elem())
}

func (t *ThreatFeeds) normalize() {
	clean := func(in []string) []string {
		out := []string{}
		seen := map[string]bool{}
		for _, raw := range in {
			s := strings.TrimSpace(raw)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
		return out
	}
	t.CustomLists = clean(t.CustomLists)
	t.AllowedIPs = clean(t.AllowedIPs)
}

func (cb *Countries) normalize() {
	if cb.Mode == "" {
		cb.Mode = CountryBlock
	}
	codes := []string{}
	seen := map[string]bool{}
	for _, raw := range cb.Codes {
		s := strings.ToUpper(strings.TrimSpace(raw))
		if s != "" && !seen[s] {
			seen[s] = true
			codes = append(codes, s)
		}
	}
	sort.Strings(codes)
	cb.Codes = codes
	cb.Mirror = strings.TrimSpace(cb.Mirror)
	if cb.Mirror != "" && !strings.HasSuffix(cb.Mirror, "/") {
		cb.Mirror += "/"
	}
}

func boolPtr(v bool) *bool { return &v }

// fillLists turns every nil list in the config, however deep, into an
// empty one. The web interface reads each list as an array, and a null in
// the saved file (a console edit that filtered a list down to nothing, an
// older file) left a page unable to open. Nil pointers stay nil: for the
// optional sections (PPPoE, Static) that means "not set".
func fillLists(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			fillLists(v.Elem())
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Field(i); f.CanSet() {
				fillLists(f)
			}
		}
	case reflect.Slice:
		if v.IsNil() {
			v.Set(reflect.MakeSlice(v.Type(), 0, 0))
			return
		}
		for i := 0; i < v.Len(); i++ {
			fillLists(v.Index(i))
		}
	}
}

// Default returns the factory configuration: first NIC is WAN (DHCP), the
// rest are bridged into one LAN at 192.168.1.1/24.
func Default(nics []string) *Config {
	wanDev, lanDevs := "eth0", []string{"eth1"}
	if len(nics) > 0 {
		wanDev = nics[0]
		if len(nics) == 1 && wanDev == "eth1" {
			lanDevs = []string{"eth0"}
		}
	}
	if len(nics) > 1 {
		lanDevs = nics[1:]
	}
	c := &Config{
		Schema: SchemaVersion,
		System: System{Hostname: "gatenova", Domain: "lan", Timezone: "America/New_York", FlowOffload: true},
		WANs: []WAN{{
			ID: "wan1", Name: "WAN 1", Device: wanDev, Type: WANDHCP, Enabled: true,
			IPv6: WANIPv6{Enabled: true, PrefixHint: 56},
		}},
		MultiWAN: MultiWAN{Mode: MWFailover},
		LANs: []LAN{{
			ID: "lan", Name: "LAN", Devices: lanDevs, Address: "192.168.1.1/24",
			DHCP: DHCP{Enabled: true, Start: "192.168.1.20", End: "192.168.1.250", LeaseHours: 12, StaticLeases: []StaticLease{}},
			Role: RoleTrusted, IPv6: LANIPv6{Enabled: true},
		}},
		DNS: DNS{Upstream: "auto", Servers: []string{}, Hosts: []HostEntry{}},
		Firewall: Firewall{
			Aliases:        []Alias{},
			Rules:          []Rule{},
			LogDefaultDrop: boolPtr(true),
			Quarantined:    []string{},
			ThreatFeeds:    ThreatFeeds{CustomLists: []string{}, AllowedIPs: []string{}},
			Countries:      Countries{Mode: CountryBlock, Codes: []string{}},
		},
		PortForwards: []PortForward{},
		Management:   Management{HTTPSPort: 443, AllowLANs: []string{"lan"}, ConfirmSeconds: 60},
	}
	c.Normalize()
	return c
}

// Interface names used on the system. PPPoE WANs get a deterministic ppp
// interface name; multi-device LANs become a bridge; VLAN LANs are vl-<id>.

func (w *WAN) IfName() string {
	if w.Type == WANPPPoE {
		return "ppp-" + w.ID
	}
	return w.LowerDevice()
}

// Tag is the 802.1Q tag the line uses on its port (0 = untagged).
func (w *WAN) Tag() int {
	if w.Type == WANPPPoE {
		if w.PPPoE != nil {
			return w.PPPoE.VLAN
		}
		return 0
	}
	return w.VLAN
}

// LowerDevice is the Ethernet device carrying the WAN: the port itself, or
// its VLAN sub-device when the ISP expects a tag.
func (w *WAN) LowerDevice() string {
	if t := w.Tag(); t > 0 {
		return fmt.Sprintf("%s.%d", w.Device, t)
	}
	return w.Device
}

func (l *LAN) IfName() string {
	if l.VLAN > 0 {
		return "vl-" + l.ID
	}
	if len(l.Devices) == 1 {
		return l.Devices[0]
	}
	return "br-" + l.ID
}

// Mark is the firewall mark / routing table offset for a WAN (1-based by
// position).
func (c *Config) WANIndex(id string) int {
	for i := range c.WANs {
		if c.WANs[i].ID == id {
			return i
		}
	}
	return -1
}

// FindRule is the firewall rule with this ID, or nil.
func (c *Config) FindRule(id string) *Rule {
	for i := range c.Firewall.Rules {
		if c.Firewall.Rules[i].ID == id {
			return &c.Firewall.Rules[i]
		}
	}
	return nil
}

func (c *Config) FindWAN(id string) *WAN {
	if i := c.WANIndex(id); i >= 0 {
		return &c.WANs[i]
	}
	return nil
}

func (c *Config) FindLAN(id string) *LAN {
	for i := range c.LANs {
		if c.LANs[i].ID == id {
			return &c.LANs[i]
		}
	}
	return nil
}

func (c *Config) FindAlias(name string) *Alias {
	for i := range c.Firewall.Aliases {
		if c.Firewall.Aliases[i].Name == name {
			return &c.Firewall.Aliases[i]
		}
	}
	return nil
}

func (c *Config) EnabledWANs() []*WAN {
	var out []*WAN
	for i := range c.WANs {
		if c.WANs[i].Enabled {
			out = append(out, &c.WANs[i])
		}
	}
	return out
}

// IPv6WAN returns the WAN that provides the delegated IPv6 prefix: the
// highest-priority enabled WAN with IPv6 on. GateNova 1.0 routes IPv6
// through a single WAN.
func (c *Config) IPv6WAN() *WAN {
	var best *WAN
	for _, w := range c.EnabledWANs() {
		if !w.IPv6.Enabled {
			continue
		}
		if best == nil || w.Priority < best.Priority {
			best = w
		}
	}
	return best
}
