package client

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jclement/gatecrash/internal/protocol"
)

// edgeChannels opens the two kinds of request channel the way the edge does and
// sends one GET on each, up to and including the CloseWrite that ends it.
var edgeChannels = map[string]func(*testing.T, *Client) (gossh.Channel, *gossh.ServerConn){
	"on demand": func(t *testing.T, c *Client) (gossh.Channel, *gossh.ServerConn) {
		conn, _, agent := sshPair(t)
		opens := agent.HandleChannelOpen(protocol.ChannelHTTP)
		go func() {
			for newCh := range opens {
				go c.handleHTTPChannel(newCh)
			}
		}()
		ch, reqs, err := conn.OpenChannel(protocol.ChannelHTTP, gossh.Marshal(testRequestData))
		if err != nil {
			t.Fatalf("open channel: %v", err)
		}
		go gossh.DiscardRequests(reqs)
		sendGet(t, ch)
		return ch, conn
	},
	"warm": func(t *testing.T, c *Client) (gossh.Channel, *gossh.ServerConn) {
		conn, offers, agent := sshPair(t)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go c.maintainWarmPool(ctx, agent, make(chan struct{}))
		ch, reqs, err := (<-offers).Accept()
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		go gossh.DiscardRequests(reqs)
		if err := protocol.WriteHTTPPrelude(ch, &testRequestData); err != nil {
			t.Fatalf("write prelude: %v", err)
		}
		sendGet(t, ch)
		return ch, conn
	},
}

var testRequestData = protocol.HTTPChannelData{
	RequestID: "req-1", Method: "GET", URI: "/", Host: "example.test", RemoteAddr: "203.0.113.7",
}

func sendGet(t *testing.T, ch gossh.Channel) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://example.test/", nil)
	if err := req.Write(ch); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if err := ch.CloseWrite(); err != nil {
		t.Fatalf("close write: %v", err)
	}
}

func clientFor(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	backend := httptest.NewServer(handler)
	t.Cleanup(backend.Close)
	host, port := splitHostPort(t, backend.Listener.Addr().String())
	return New(Config{TargetHost: host, TargetPort: port}, "test")
}

// TestAbandonedRequestIsCancelledAtBackend: when the edge closes a request's
// channel, or the whole connection goes, the backend must be told, even while it
// is sending nothing. It used to keep the request forever.
func TestAbandonedRequestIsCancelledAtBackend(t *testing.T) {
	leave := map[string]func(gossh.Channel, *gossh.ServerConn){
		"channel closed":  func(ch gossh.Channel, _ *gossh.ServerConn) { ch.Close() },
		"connection lost": func(_ gossh.Channel, conn *gossh.ServerConn) { conn.Close() },
	}
	for kind, open := range edgeChannels {
		for how, depart := range leave {
			for _, streaming := range []bool{false, true} {
				name := kind + ", " + how + ", before headers"
				if streaming {
					name = kind + ", " + how + ", quiet stream"
				}
				t.Run(name, func(t *testing.T) {
					reached, cancelled := make(chan struct{}), make(chan struct{})
					c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
						if streaming {
							w.Header().Set("Content-Type", "text/event-stream")
							w.(http.Flusher).Flush()
						}
						close(reached)
						select {
						case <-r.Context().Done():
							close(cancelled)
						case <-time.After(10 * time.Second):
						}
					})
					ch, conn := open(t, c)
					select {
					case <-reached:
					case <-time.After(5 * time.Second):
						t.Fatal("request never reached the backend")
					}
					if streaming {
						// The stream is established end to end before leaving.
						if _, err := http.ReadResponse(bufio.NewReader(ch), nil); err != nil {
							t.Fatalf("read response: %v", err)
						}
					}
					depart(ch, conn)
					select {
					case <-cancelled:
					case <-time.After(5 * time.Second):
						t.Fatal("backend request still running 5s after the visitor left")
					}
				})
			}
		}
	}
}

// TestEndOfRequestIsNotADeparture: every ordinary request ends with CloseWrite.
// Taking that for the visitor leaving would cancel any request whose backend
// needs a moment to think.
func TestEndOfRequestIsNotADeparture(t *testing.T) {
	for kind, open := range edgeChannels {
		t.Run(kind, func(t *testing.T) {
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
					t.Error("backend request cancelled while the visitor was waiting")
				case <-time.After(300 * time.Millisecond):
				}
				io.WriteString(w, "worth the wait")
			})
			ch, _ := open(t, c)
			resp, err := http.ReadResponse(bufio.NewReader(ch), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "worth the wait" {
				t.Fatalf("body %q, err %v", body, err)
			}
		})
	}
}

// TestAbandonedUpgradeSetup: an upgrade backend that accepts and never finishes
// TLS must be let go when the visitor leaves.
func TestAbandonedUpgradeSetup(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	greeted, released := make(chan struct{}), make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Read(make([]byte, 1)) // the ClientHello has begun
		close(greeted)
		io.Copy(io.Discard, conn) // returns when the agent hangs up
		close(released)
	}()
	host, port := splitHostPort(t, ln.Addr().String())
	c := New(Config{TargetHost: host, TargetPort: port, TargetTLS: "tls-insecure"}, "test")
	conn, _, agent := sshPair(t)
	opens := agent.HandleChannelOpen(protocol.ChannelHTTP)
	go func() {
		for newCh := range opens {
			go c.handleHTTPChannel(newCh)
		}
	}()
	ch, reqs, err := conn.OpenChannel(protocol.ChannelHTTP, gossh.Marshal(testRequestData))
	if err != nil {
		t.Fatal(err)
	}
	go gossh.DiscardRequests(reqs)
	io.WriteString(ch, "GET / HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	for _, step := range []struct {
		done chan struct{}
		what string
		then func()
	}{{greeted, "handshake never started", func() { ch.Close() }}, {released, "backend still held 5s after the visitor left", func() {}}} {
		select {
		case <-step.done:
			step.then()
		case <-time.After(5 * time.Second):
			t.Fatal(step.what)
		}
	}
}
