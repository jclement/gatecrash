package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jclement/gatecrash/internal/config"
)

// TestMissingPolicyDenies: a tunnel that names a policy which is not loaded must
// be closed, not open.
func TestMissingPolicyDenies(t *testing.T) {
	for name, spec := range map[string]TunnelSpec{
		"ip":   {ID: "t", Type: "http", Hostnames: []string{"app.test"}, IPPolicyID: "gone"},
		"auth": {ID: "t", Type: "http", Hostnames: []string{"app.test"}, AuthPolicyID: "gone"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newPolicyTestServer(t)
			tunnel := newTunnelState(spec)
			tunnel.AddClient(fakeConn(1), "")
			s.registry.Register(tunnel)
			w := httptest.NewRecorder()
			s.ServeHTTP(w, httptest.NewRequest("GET", "http://app.test/", nil))
			if w.Code != http.StatusServiceUnavailable {
				t.Errorf("got %d, want 503", w.Code)
			}
		})
	}
}

func TestIdentityHeaderSpellingsStripped(t *testing.T) {
	h := http.Header{
		"X-Gatecrash-User": {"a"}, "X_gatecrash_user": {"a"}, "x_gatecrash-ROLE": {"a"},
		"Remote_user": {"a"}, "X-Other": {"keep"},
	}
	stripTrustedHeaders(h)
	delHeaderVariants(h, "Remote-User")
	if len(h) != 1 || h.Get("X-Other") != "keep" {
		t.Errorf("left %v", h)
	}
}

// TestVisitorCannotSpeakForTheEdge: forwarding claims and Connection-named
// headers stop at the edge, while an upgrade still asks for one.
func TestVisitorCannotSpeakForTheEdge(t *testing.T) {
	got := make(chan http.Header, 1)
	visitors := tunnelTo(t, func(ch gossh.Channel, _ <-chan *gossh.Request) {
		defer ch.Close()
		req, err := http.ReadRequest(bufio.NewReader(ch))
		if err != nil {
			t.Errorf("agent read request: %v", err)
			return
		}
		got <- req.Header
		io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	})
	for in, want := range map[string]string{
		"X-Real-Ip, X-Forwarded-For": "",
		"X-Real-Ip, upgrade":         "Upgrade",
	} {
		req, _ := http.NewRequest("GET", visitors.URL, nil)
		req.Header.Set("Connection", in)
		req.Header.Set("X-Forwarded-For", "1.2.3.4")
		req.Header.Set("Forwarded", "for=1.2.3.4")
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		h := <-got
		if h.Get("Connection") != want || h.Get("X-Forwarded-For") != "" || h.Get("Forwarded") != "" {
			t.Errorf("%q reached the agent as %v", in, h)
		}
	}
}

// TestRemovedTunnelDisconnectsClients: its credential no longer exists, so
// neither should a connection made with it.
func TestRemovedTunnelDisconnectsClients(t *testing.T) {
	r := NewRegistry()
	r.Reload([]TunnelSpec{{ID: "keep"}, {ID: "gone"}})
	gone := r.FindByID("gone")
	keep := r.FindByID("keep")
	gone.AddClient(fakeConn(1), "")
	keep.AddClient(fakeConn(1), "")
	r.Reload([]TunnelSpec{{ID: "keep"}})
	if gone.ClientCount() != 0 || keep.ClientCount() != 1 {
		t.Errorf("gone has %d clients, keep has %d", gone.ClientCount(), keep.ClientCount())
	}
}

// TestTCPPortFollowsReload: once a port moves, its connections belong to the new
// tunnel, and to its access policy.
func TestTCPPortFollowsReload(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	s := &Server{registry: NewRegistry()}
	s.registry.Reload([]TunnelSpec{{ID: "old", Type: "tcp", ListenPort: port}})
	go s.acceptTCP(ln, port)
	s.registry.Reload([]TunnelSpec{{ID: "new", Type: "tcp", ListenPort: port}})
	s.registry.FindByID("new").AddClient(refusingConn{}, "")

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.ReadAll(c)
	if n := s.registry.FindByID("new").Metrics.RequestCount.Load(); n != 1 {
		t.Errorf("new tunnel saw %d connections, want 1", n)
	}
	if !s.registry.FindByID("new").IsConnected() {
		t.Error("an agent that refused one channel lost its connection")
	}
}

// refusingConn is an agent that is alive but declines every channel.
type refusingConn struct{ fakeConn }

func (refusingConn) OpenChannel(string, []byte) (gossh.Channel, <-chan *gossh.Request, error) {
	return nil, nil, &gossh.OpenChannelError{Reason: gossh.ConnectionFailed}
}

func TestRegeneratingSecretDisconnectsClients(t *testing.T) {
	s := newPolicyTestServer(t)
	s.cfg.Tunnel = []config.Tunnel{{ID: "app", Type: "http", Hostnames: []string{"app.test"}, SecretHash: "old"}}
	s.registry.Reload([]TunnelSpec{{ID: "app", Type: "http"}})
	s.registry.FindByID("app").AddClient(fakeConn(1), "")

	r := httptest.NewRequest("POST", "/api/tunnels/app/regenerate", nil)
	r.SetPathValue("id", "app")
	w := httptest.NewRecorder()
	s.handleRegenerateSecret(w, r)
	if w.Code != http.StatusOK || s.registry.FindByID("app").IsConnected() {
		t.Errorf("status %d, still connected %t", w.Code, s.registry.FindByID("app").IsConnected())
	}
}
