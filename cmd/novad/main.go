// novad is GateNova's single binary. Subcommands:
//
//	novad boot                 render config and load firewall (early boot)
//	novad boot-check           verify services and local UDP+TCP DNS for A/B boot
//	novad agent                privileged daemon (root)
//	novad api                  web UI and API (unprivileged)
//	novad dns-proxy            encrypted DNS forwarder (unprivileged)
//	novad ssh                  the console menu over SSH (root; optional)
//	novad console              text menu on the local console
//	novad install [--disk D --yes] install to an internal disk (asks, or not)
//	novad hook ...             called by pppd and dnsmasq
//	novad render -c F -o DIR   write generated files for inspection
//	novad dev                  agent (dry-run) + UI on http://localhost:8080
//	novad version
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"gatenova/internal/agent"
	"gatenova/internal/api"
	"gatenova/internal/config"
	"gatenova/internal/console"
	"gatenova/internal/dnsproxy"
	"gatenova/internal/gen"
	"gatenova/internal/sshd"
	"gatenova/web"

	"golang.org/x/crypto/ssh"
)

var version = "2.0.0"

var defaultSock = "/run/gatenova/agent.sock"

func init() {
	// For development: point console/hook at a dry-run agent.
	if s := os.Getenv("GATENOVA_SOCKET"); s != "" {
		defaultSock = s
	}
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "boot":
		err = runBoot()
	case "boot-check":
		err = runBootCheck(args)
	case "agent":
		err = runAgent(args)
	case "api":
		err = runAPI(args)
	case "dev":
		err = runDev(args)
	case "dns-proxy":
		err = runDNSProxy(args)
	case "console":
		err = console.Run(defaultSock, version)
	case "install":
		err = runInstall(args)
	case "ssh":
		err = runSSH(args)
	case "hook":
		err = runHook(args)
	case "render":
		err = runRender(args)
	case "version", "--version", "-v":
		fmt.Println("GateNova", version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: novad boot|boot-check|agent|api|dns-proxy|ssh|console|install|hook|render|dev|version")
	os.Exit(2)
}

// runDNSProxy is the encrypted DNS forwarder behind dnsmasq
// (gatenova-dns-proxy.service). SIGHUP drops every upstream connection:
// the agent sends it when the router's traffic moves to another WAN.
func runDNSProxy(args []string) error {
	fs := flag.NewFlagSet("dns-proxy", flag.ExitOnError)
	path := fs.String("c", "", "settings file (default: the service's credential)")
	_ = fs.Parse(args)
	if *path == "" {
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return errors.New("no settings: pass -c FILE or run it as gatenova-dns-proxy.service")
		}
		*path = filepath.Join(dir, "config")
	}
	cfg, err := dnsproxy.LoadConfig(*path)
	if err != nil {
		return err
	}
	p, err := dnsproxy.New(cfg)
	if err != nil {
		return err
	}
	if err := p.Listen(); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			slog.Info("route changed: reconnecting to the encrypted DNS servers")
			p.Reset()
		}
	}()
	slog.Info("encrypted DNS forwarder ready", "listen", p.Addr(), "servers", len(cfg.Servers), "fallback", len(cfg.Fallback) > 0)
	return p.Serve(ctx)
}

func runBoot() error {
	a := agent.New(agent.Real{}, version)
	if err := a.Load(); err != nil {
		return err
	}
	return a.Boot()
}

func runAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	sock := fs.String("socket", defaultSock, "control socket")
	dry := fs.Bool("dry-run", false, "do not touch the system; write files under --root")
	root := fs.String("root", "/tmp/gatenova-dry", "root directory for --dry-run")
	group := fs.String("group", "gatenova", "group allowed to use the socket")
	_ = fs.Parse(args)

	var sys agent.System = agent.Real{}
	if *dry {
		sys = &agent.Dry{Root: *root}
	}
	a := agent.New(sys, version)
	if err := a.Load(); err != nil {
		return err
	}
	if err := a.Boot(); err != nil {
		slog.Error("boot", "err", err)
	}
	if !*dry {
		a.FlushRules()
	}
	a.Start()
	// Stopping (a reboot, an update) saves device usage and line quality
	// first; they are otherwise written every few minutes.
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGTERM, os.Interrupt)
		<-c
		a.SaveState()
		os.Exit(0)
	}()
	gid := -1
	if g, err := user.LookupGroup(*group); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	slog.Info("agent listening", "socket", *sock, "dry_run", *dry)
	return a.Serve(*sock, gid)
}

func runAPI(args []string) error {
	fs := flag.NewFlagSet("api", flag.ExitOnError)
	listen := fs.String("listen", ":443", "HTTPS address")
	httpListen := fs.String("http", ":80", "HTTP redirect address (empty to disable)")
	sock := fs.String("socket", defaultSock, "agent socket")
	data := fs.String("data", "/var/lib/gatenova-api", "data directory")
	dev := fs.Bool("dev", false, "plain HTTP for development")
	sshAuth := fs.String("ssh-auth", "/run/gatenova-api/ssh-auth.sock", "socket novad ssh asks to sign in (empty to disable)")
	_ = fs.Parse(args)
	s := api.New(api.Options{Listen: *listen, HTTPListen: *httpListen, AutoPort: !*dev && *listen == ":443", AgentSock: *sock, DataDir: *data, Static: web.FS(), Dev: *dev})
	if *sshAuth != "" {
		go func() {
			if err := s.ServeSSHAuth(*sshAuth); err != nil {
				slog.Error("ssh sign-in socket", "err", err)
			}
		}()
	}
	return s.ListenAndServe()
}

// runDev runs a dry-run agent and the UI together for development.
func runDev(args []string) error {
	fs := flag.NewFlagSet("dev", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8080", "address")
	root := fs.String("root", filepath.Join(os.TempDir(), "gatenova-dev"), "dry-run root")
	_ = fs.Parse(args)
	sock := filepath.Join(*root, "agent.sock")
	a := agent.New(&agent.Dry{Root: *root}, version)
	if err := a.Load(); err != nil {
		return err
	}
	_ = a.Boot()
	a.Start()
	go func() {
		if err := a.Serve(sock, -1); err != nil {
			slog.Error("agent", "err", err)
			os.Exit(1)
		}
	}()
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	fmt.Printf("GateNova dev UI: http://%s  (dry-run root %s)\n", *listen, *root)
	s := api.New(api.Options{Listen: *listen, AgentSock: sock, DataDir: filepath.Join(*root, "api"), Static: web.FS(), Dev: true})
	return s.ListenAndServe()
}

// runHook relays pppd/dnsmasq callbacks to the agent.
//
//	novad hook ppp-up <wan-id> [dns1] [dns2]
//	novad hook dhcp <add|old|del> <mac> <ip> [hostname]
func runHook(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("hook: missing kind")
	}
	var path string
	var body any
	switch args[0] {
	case "ppp-up":
		if len(args) < 2 {
			return fmt.Errorf("hook ppp-up: missing wan id")
		}
		dns := []string{}
		for _, d := range args[2:] {
			if d != "" {
				dns = append(dns, d)
			}
		}
		path, body = "/v1/hook/ppp-up", map[string]any{"wan": args[1], "dns": dns}
	case "dhcp":
		if len(args) < 4 {
			return nil
		}
		host := ""
		if len(args) > 4 {
			host = args[4]
		}
		path, body = "/v1/hook/dhcp", map[string]string{"action": args[1], "mac": args[2], "ip": args[3], "host": host}
	case "ha":
		if len(args) < 2 {
			return fmt.Errorf("hook ha: missing state")
		}
		path, body = "/v1/hook/ha-state", map[string]string{"state": args[1]}
	default:
		return fmt.Errorf("hook: unknown kind %q", args[0])
	}
	b, _ := json.Marshal(body)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", defaultSock)
	}}}
	resp, err := c.Post("http://agent"+path, "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("hook %s returned HTTP %d", args[0], resp.StatusCode)
	}
	return nil
}

func runRender(args []string) error {
	fs := flag.NewFlagSet("render", flag.ExitOnError)
	cfgPath := fs.String("c", "/var/lib/gatenova/config.json", "config file")
	out := fs.String("o", "./rendered", "output directory")
	_ = fs.Parse(args)
	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	o, err := gen.Render(c)
	if err != nil {
		return err
	}
	for _, name := range o.ComponentNames() {
		for _, f := range o.Components[name] {
			p := filepath.Join(*out, f.Path)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(f.Mode)
			if mode == 0 {
				mode = 0o644
			}
			if err := os.WriteFile(p, []byte(f.Content), mode); err != nil {
				return err
			}
			fmt.Println(p)
		}
	}
	return nil
}

// runInstall installs to a disk: interactively by default, or without any
// question with --disk and --yes (for scripts and tests).
func runInstall(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	disk := fs.String("disk", "", "disk to install on, e.g. /dev/sda (erased)")
	yes := fs.Bool("yes", false, "do not ask before erasing --disk")
	_ = fs.Parse(args)
	if *disk == "" {
		return console.Install()
	}
	if !*yes {
		return errors.New("installing to --disk erases it: add --yes")
	}
	return console.InstallTo(*disk)
}

// runSSH serves the console menu over SSH, on the port the agent wrote.
func runSSH(args []string) error {
	fs := flag.NewFlagSet("ssh", flag.ExitOnError)
	conf := fs.String("config", gen.SSHConfPath, "settings written by the agent")
	auth := fs.String("auth", "/run/gatenova-api/ssh-auth.sock", "the web interface's sign-in socket")
	keys := fs.String("keys", "/var/lib/gatenova/ssh", "host key directory")
	sock := fs.String("socket", defaultSock, "agent socket")
	_ = fs.Parse(args)
	var c gen.SSHConf
	b, err := os.ReadFile(*conf)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &c); err != nil || c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("%s: bad settings", *conf)
	}
	hk, err := sshd.LoadHostKey(*keys)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", c.Port))
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	agentc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", *sock)
		}}}
	srv := &sshd.Server{Auth: sshd.NewSocketAuth(*auth), HostKeys: []ssh.Signer{hk}, KeysOnly: c.KeysOnly,
		Command: []string{exe, "console"}, Version: version,
		Event: func(level, text string) {
			body, _ := json.Marshal(map[string]string{"level": level, "text": text})
			if resp, err := agentc.Post("http://agent/v1/events", "application/json", bytes.NewReader(body)); err == nil {
				resp.Body.Close()
			}
		}}
	slog.Info("ssh listening", "port", c.Port, "keys_only", c.KeysOnly, "host_key", ssh.FingerprintSHA256(hk.PublicKey()))
	return srv.Serve(ln)
}
