package config

import (
	"net/url"
	"strings"
)

// UPnPHTTPPort is where miniupnpd serves its description and control.
const UPnPHTTPPort = 5000

// Update says where the router looks for new versions.
type Update struct {
	// Offline: the router never contacts an update server. New versions are
	// installed only from an uploaded update file.
	Offline bool `json:"offline"`
	// URL of a directory with the release files (SHA256SUMS, its signature
	// and the update files), for a mirror on the local network. Empty means
	// GateNova's releases on GitHub. Files from a mirror must carry the
	// same GateNova signature.
	URL string `json:"url"`
}

func (c *Config) normalizeUpdate() {
	u := strings.TrimSpace(c.Update.URL)
	if u != "" && !strings.HasSuffix(u, "/") {
		u += "/"
	}
	c.Update.URL = u
}

func (c *Config) validateUpdate(v *validator) {
	if c.Update.URL == "" {
		return
	}
	u, err := url.Parse(c.Update.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(c.Update.URL, " \t\r\n") {
		v.add("update.url", "Enter an http:// or https:// address of a directory, like https://mirror.example/gatenova/")
	}
}
