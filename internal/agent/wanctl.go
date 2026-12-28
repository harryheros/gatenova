package agent

import (
	"errors"
	"fmt"
	"strconv"

	"gatenova/internal/config"
)

// Disconnecting, connecting and reconnecting a WAN by hand. These act on
// the running line and are not settings: nothing is applied, and a reboot
// connects every enabled line again. A disconnected line counts as down
// (traffic moves to the others at once), is not probed, and its time down
// is not an outage in the line quality history.

// WANAction runs action ("disconnect", "connect" or "reconnect") on WAN id.
func (a *Agent) WANAction(id, action, who string) error {
	a.mu.Lock()
	cfg := a.running
	a.mu.Unlock()
	w := cfg.FindWAN(id)
	if w == nil {
		return fmt.Errorf("no WAN %q", id)
	}
	if !w.Enabled {
		return fmt.Errorf("%s is switched off in its settings", w.Name)
	}
	by := ""
	if who != "" {
		by = " by " + who
	}
	held := false
	for _, h := range a.health.Held() {
		held = held || h == id
	}
	switch action {
	case "disconnect":
		if held {
			return nil
		}
		a.health.Hold(id, true)
		if err := a.wanDown(w); err != nil {
			a.health.Hold(id, false)
			return fmt.Errorf("could not disconnect %s: %w", w.Name, err)
		}
		n := a.closeWANConnections(cfg, id)
		others := len(cfg.EnabledWANs()) > 1
		switch {
		case others && n > 0:
			a.events.Add(LevelInfo, "%s disconnected%s; traffic moved to the remaining lines, %d connection(s) closed", w.Name, by, n)
		case others:
			a.events.Add(LevelInfo, "%s disconnected%s; traffic moved to the remaining lines", w.Name, by)
		default:
			a.events.Add(LevelInfo, "%s disconnected%s", w.Name, by)
		}
	case "connect":
		if err := a.wanUp(w); err != nil {
			return fmt.Errorf("could not connect %s: %w", w.Name, err)
		}
		a.health.Hold(id, false)
		a.events.Add(LevelInfo, "%s connecting%s", w.Name, by)
	case "reconnect":
		if held {
			return a.WANAction(id, "connect", who)
		}
		switch w.Type {
		case config.WANPPPoE:
			// A new session usually brings a new address: the old one's
			// connections cannot carry on.
			if _, err := a.sys.Run("systemctl", "restart", pppUnit(id)); err != nil {
				return fmt.Errorf("could not reconnect %s: %w", w.Name, err)
			}
			a.closeWANConnections(cfg, id)
		case config.WANDHCP:
			if _, err := a.sys.Run("networkctl", "reconfigure", w.IfName()); err != nil {
				return fmt.Errorf("could not reconnect %s: %w", w.Name, err)
			}
		default:
			return errors.New("a line with a fixed address has nothing to renew; disconnect and connect it instead")
		}
		a.events.Add(LevelInfo, "%s reconnecting%s", w.Name, by)
	default:
		return fmt.Errorf("unknown action %q", action)
	}
	return nil
}

func pppUnit(id string) string { return "gatenova-ppp@" + id + ".service" }

func (a *Agent) wanDown(w *config.WAN) error {
	if w.Type == config.WANPPPoE {
		_, err := a.sys.Run("systemctl", "stop", pppUnit(w.ID))
		return err
	}
	_, err := a.sys.Run("networkctl", "down", w.IfName())
	return err
}

func (a *Agent) wanUp(w *config.WAN) error {
	if w.Type == config.WANPPPoE {
		_, err := a.sys.Run("systemctl", "start", pppUnit(w.ID))
		return err
	}
	_, err := a.sys.Run("networkctl", "up", w.IfName())
	return err
}

// closeWANConnections closes the connections that leave or arrive by the
// WAN (its mark), so devices reconnect over the remaining lines at once
// rather than wait for the dead ones to time out.
func (a *Agent) closeWANConnections(cfg *config.Config, id string) int {
	idx := cfg.WANIndex(id) + 1 // its connections carry mark 1 for the first WAN
	if idx < 1 || a.sys.DryRun() {
		return 0
	}
	closed := 0
	for _, fam := range []string{"ipv4", "ipv6"} {
		out, _ := a.sys.Run("conntrack", "-D", "-f", fam, "--mark", strconv.Itoa(idx)+"/0xff")
		closed += parseConntrackDeleted(out)
	}
	return closed
}

// reassertDisconnected keeps lines disconnected by hand down after an
// apply, which may have brought their interfaces up again.
func (a *Agent) reassertDisconnected(cfg *config.Config) bool {
	ok := true
	for _, id := range a.health.Held() {
		if w := cfg.FindWAN(id); w != nil && w.Enabled {
			if err := a.wanDown(w); err != nil {
				ok = false
			}
		}
	}
	return ok
}
