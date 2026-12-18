package agent

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gatenova/internal/config"
)

func testNotifier(t *testing.T) (*notifier, *[]message, *bool) {
	t.Helper()
	var sent []message
	fail := false
	n := newNotifier()
	n.deliver = func(_ config.Notify, _ string, ch string, m message) error {
		if fail {
			return errors.New("no route")
		}
		sent = append(sent, m)
		return nil
	}
	return n, &sent, &fail
}

func notifyCfg() *config.Config {
	c := config.Default([]string{"eth0", "eth1"})
	c.System.Timezone = "UTC"
	c.Notify.Webhooks = []config.Webhook{{ID: "w1", Name: "x", Enabled: true, Format: "json", URL: "http://192.168.1.20/hook"}}
	return c
}

var t0 = time.Date(2026, 12, 12, 10, 2, 0, 0, time.UTC)

func wan(state string) []WANStatus { return []WANStatus{{ID: "wan1", Name: "Fiber", State: state}} }

func TestShortOutagesAreNotReported(t *testing.T) {
	n, sent, _ := testNotifier(t)
	c := notifyCfg()
	n.observe(c, wan("down"), t0)
	n.observe(c, wan("down"), t0.Add(4*time.Minute))
	n.observe(c, wan("up"), t0.Add(4*time.Minute+30*time.Second)) // a redial, a reboot of the modem
	n.flush(c, t0.Add(5*time.Minute))
	if len(*sent) != 0 {
		t.Fatalf("sent %+v", *sent)
	}
}

// With every line down nothing can go out: the report waits and leaves
// when the line is back, with the times.
func TestOutageReportedAfterRecovery(t *testing.T) {
	n, sent, fail := testNotifier(t)
	c := notifyCfg()
	*fail = true
	n.observe(c, wan("down"), t0)
	n.observe(c, wan("down"), t0.Add(6*time.Minute))
	n.flush(c, t0.Add(6*time.Minute))
	if len(*sent) != 0 || len(n.queue) != 1 {
		t.Fatalf("queued %d, sent %d", len(n.queue), len(*sent))
	}
	*fail = false
	n.observe(c, wan("up"), t0.Add(12*time.Minute))
	n.flush(c, t0.Add(12*time.Minute))
	if len(*sent) != 2 {
		t.Fatalf("sent %+v", *sent)
	}
	if !strings.Contains((*sent)[0].Title, "Fiber is down") || !strings.Contains((*sent)[1].Body, "from 10:02 to 10:14 (12 minutes)") {
		t.Errorf("messages: %+v", *sent)
	}
	if len(n.queue) != 0 {
		t.Error("queue not emptied")
	}
}

func TestEventsCanBeTurnedOff(t *testing.T) {
	n, sent, _ := testNotifier(t)
	c := notifyCfg()
	c.Notify.Events.WANDown = false
	n.observe(c, wan("down"), t0)
	n.observe(c, wan("down"), t0.Add(30*time.Minute))
	n.flush(c, t0.Add(30*time.Minute))
	c.Notify.Webhooks = nil // and without a channel nothing is kept
	c.Notify.Events.WANDown = true
	n.observe(c, wan("down"), t0.Add(60*time.Minute))
	if len(*sent) != 0 || len(n.queue) != 0 {
		t.Errorf("sent %v queued %v", *sent, n.queue)
	}
}

func TestLoginFailureAlert(t *testing.T) {
	n, sent, _ := testNotifier(t)
	c := notifyCfg()
	for i := range 5 {
		n.loginFailed(c, "192.168.1.77", t0.Add(time.Duration(i)*time.Minute))
	}
	n.loginFailed(c, "192.168.1.77", t0.Add(6*time.Minute)) // no second alert within 30 minutes
	n.flush(c, t0.Add(7*time.Minute))
	if len(*sent) != 1 || !strings.Contains((*sent)[0].Body, "192.168.1.77") {
		t.Fatalf("sent %+v", *sent)
	}
}

func TestWebhookFormats(t *testing.T) {
	var body, title string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body, title = string(b), r.Header.Get("Title")
	}))
	defer s.Close()
	m := message{Kind: "wan_down", Title: "Fiber is down", Body: "Since 10:02.", Time: t0}
	for format, want := range map[string]string{
		"json":    `"event":"wan_down"`,
		"discord": `{"content":"**Fiber is down**\nSince 10:02."}`,
		"slack":   `{"text":"*Fiber is down*\nSince 10:02."}`,
		"ntfy":    "Since 10:02.",
	} {
		err := sendWebhook(config.Webhook{Format: format, URL: s.URL}, "edge", m)
		if err != nil || !strings.Contains(body, want) {
			t.Errorf("%s: err %v body %q", format, err, body)
		}
		if format == "ntfy" && title != "[edge] Fiber is down" {
			t.Errorf("ntfy title %q", title)
		}
	}
}

// A minimal SMTP server is enough to check what is sent.
func TestEmail(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		say := func(s string) { conn.Write([]byte(s + "\r\n")) }
		say("220 test")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					say("250 ok")
					got <- data.String()
					continue
				}
				data.WriteString(line)
				continue
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"):
				say("250 test")
			case cmd == "DATA":
				inData = true
				say("354 go")
			case cmd == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	e := config.NotifyEmail{Enabled: true, Server: host, Security: "none", From: "router@example.com", To: []string{"me@example.com"}}
	e.Port = atoiOr(port, 25)
	if err := sendEmail(e, "edge", message{Title: "Fiber is down", Body: "Since 10:02.", Time: t0}); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	for _, want := range []string{"From: GateNova <router@example.com>\r\n", "To: me@example.com\r\n", "Subject: [edge] Fiber is down\r\n", "Content-Type: text/plain; charset=utf-8\r\n", "\r\n\r\nSince 10:02."} {
		if !strings.Contains(msg, want) {
			t.Errorf("mail missing %q:\n%s", want, msg)
		}
	}
}
