package config

import (
	"fmt"
	"net"
	"strings"
	"unicode/utf8"
)

const (
	maxDeviceMetaEntries = 512
	maxDeviceNameRunes   = 64
	maxDeviceNotesRunes  = 256
)

// DeviceMeta holds optional user-assigned display details for a known LAN
// device, keyed by canonical lowercase MAC address. These labels are shown
// only in GateNova's UI and are never published as DNS records or applied to
// system services.
type DeviceMeta struct {
	MAC      string `json:"mac"`
	Name     string `json:"name,omitempty"`
	Category string `json:"category,omitempty"`
	Notes    string `json:"notes,omitempty"`
}

var validDeviceCategories = map[string]bool{
	"":        true,
	"phone":   true,
	"laptop":  true,
	"desktop": true,
	"server":  true,
	"tv":      true,
	"gamepad": true,
	"printer": true,
	"camera":  true,
	"speaker": true,
	"chip":    true,
}

// FindDeviceMeta returns the custom metadata entry for a MAC address, or nil.
func (c *Config) FindDeviceMeta(mac string) *DeviceMeta {
	want := canonicalMAC(mac)
	if want == "" {
		return nil
	}
	for i := range c.Devices {
		if canonicalMAC(c.Devices[i].MAC) == want {
			return &c.Devices[i]
		}
	}
	return nil
}

func canonicalMAC(raw string) string {
	s := strings.TrimSpace(raw)
	if hw, err := net.ParseMAC(s); err == nil && len(hw) == 6 {
		return hw.String()
	}
	return strings.ToLower(s)
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func (c *Config) normalizeDevices() {
	if len(c.Devices) == 0 {
		c.Devices = nil
		return
	}
	out := make([]DeviceMeta, 0, len(c.Devices))
	for _, d := range c.Devices {
		d.MAC = canonicalMAC(d.MAC)
		d.Name = strings.TrimSpace(d.Name)
		d.Category = strings.ToLower(strings.TrimSpace(d.Category))
		d.Notes = strings.TrimSpace(d.Notes)
		if d.Name == "" && d.Category == "" && d.Notes == "" {
			continue
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		c.Devices = nil
		return
	}
	c.Devices = out
}

func (c *Config) validateDevices(v *validator) {
	if len(c.Devices) > maxDeviceMetaEntries {
		v.add("devices", "Enter at most %d customized devices", maxDeviceMetaEntries)
	}
	seen := map[string]bool{}
	for i, d := range c.Devices {
		p := fmt.Sprintf("devices[%d]", i)
		hw, ok := validEthernetMAC(d.MAC)
		if !ok {
			v.add(p+".mac", "Enter a valid unicast MAC address")
		} else {
			key := hw.String()
			if seen[key] {
				v.add(p+".mac", "Duplicate device entry for %s", key)
			}
			seen[key] = true
		}
		if utf8.RuneCountInString(d.Name) > maxDeviceNameRunes {
			v.add(p+".name", "Display name must be at most %d characters", maxDeviceNameRunes)
		} else if hasControlChar(d.Name) {
			v.add(p+".name", "Display name contains invalid control characters")
		}
		if !validDeviceCategories[d.Category] {
			v.add(p+".category", "Choose a valid device category")
		}
		if utf8.RuneCountInString(d.Notes) > maxDeviceNotesRunes {
			v.add(p+".notes", "Notes must be at most %d characters", maxDeviceNotesRunes)
		} else if hasControlChar(d.Notes) {
			v.add(p+".notes", "Notes contain invalid control characters")
		}
	}
}

func deviceMetaLabel(d DeviceMeta) string {
	if d.Name != "" {
		return d.Name
	}
	return d.MAC
}
