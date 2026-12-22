package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// TestHostileTargetsStopAtEdge: only a path of reasonable length may reach the
// agent, and refusing anything else must not cost the tunnel its connection.
func TestHostileTargetsStopAtEdge(t *testing.T) {
	visitors := tunnelTo(t, func(ch gossh.Channel, _ <-chan *gossh.Request) {
		defer ch.Close()
		req, err := http.ReadRequest(bufio.NewReader(ch))
		if err != nil {
			t.Errorf("agent read request: %v", err)
			return
		}
		if req.URL.Path != "/fine" {
			t.Errorf("agent was sent %q", req.RequestURI)
		}
		io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	})
	for _, tc := range []struct {
		line string
		want int
	}{
		{"GET a:b:c@10.0.0.5:9000/secret HTTP/1.1", 400},
		{"GET http://10.0.0.5/ HTTP/1.1", 400},
		{"GET * HTTP/1.1", 400},
		{"GET /?#%zz HTTP/1.1", 400},
		{"GET /" + strings.Repeat("a", 300<<10) + " HTTP/1.1", 414},
		{"GET /fine HTTP/1.1", 200}, // the tunnel survived all of that
	} {
		conn, err := net.Dial("tcp", visitors.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, tc.line+"\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		conn.Close()
		if err != nil {
			t.Fatalf("%.40s: %v", tc.line, err)
		}
		if resp.StatusCode != tc.want {
			t.Errorf("%.40s: got %d, want %d", tc.line, resp.StatusCode, tc.want)
		}
	}
}

// TestSilentConnectionDelaysNobody: a peer that connects and never sends its
// ClientHello must not hold up the ones behind it.
func TestSilentConnectionDelaysNobody(t *testing.T) {
	certs := httptest.NewTLSServer(nil)
	defer certs.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{tlsConfig: certs.TLS, registry: NewRegistry()}
	srv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(s.newSNIListener(ln)) }()

	for range 3 {
		silent, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
	}
	client := certs.Client()
	client.Timeout = 3 * time.Second
	resp, err := client.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("held up by silent connections: %v", err)
	}
	resp.Body.Close()

	srv.Close()
	select {
	case err := <-served:
		if err != http.ErrServerClosed {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not stop when closed")
	}
}
