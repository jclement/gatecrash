package server

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jclement/gatecrash/internal/protocol"
)

// tunnelTo serves visitors through proxyHTTP over a real SSH connection whose
// far end hands each request channel to agent. A real connection matters: what
// is tested is how closing a channel looks from the other side.
func tunnelTo(t *testing.T, agent func(gossh.Channel, <-chan *gossh.Request)) *httptest.Server {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &gossh.ServerConfig{NoClientAuth: true}
	serverConfig.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	edge := make(chan gossh.Conn, 1)
	go func() {
		defer close(edge)
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		conn, chans, reqs, err := gossh.NewServerConn(nc, serverConfig)
		if err != nil {
			return
		}
		go gossh.DiscardRequests(reqs)
		go func() {
			for newCh := range chans {
				newCh.Reject(gossh.UnknownChannelType, "")
			}
		}()
		edge <- conn
	}()
	client, err := gossh.Dial("tcp", ln.Addr().String(), &gossh.ClientConfig{HostKeyCallback: gossh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	opens := client.HandleChannelOpen(protocol.ChannelHTTP)
	go func() {
		for newCh := range opens {
			ch, reqs, err := newCh.Accept()
			if err == nil {
				go agent(ch, reqs)
			}
		}
	}()
	conn, ok := <-edge
	if !ok {
		t.Fatal("SSH handshake failed")
	}
	tunnel := &TunnelState{ID: "t1", Type: "http"}
	tunnel.AddClient(conn, "127.0.0.1:1")
	s := &Server{}
	visitors := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.proxyHTTP(w, r, tunnel)
	}))
	t.Cleanup(func() {
		client.Close() // first: a stuck proxyHTTP would keep visitors.Close waiting
		visitors.Close()
	})
	return visitors
}

// TestVisitorLeavingClosesChannel: nothing travels on a quiet response, so the
// edge has to notice the visitor leaving by itself and close the channel, which
// is the client agent's only cue to abandon the backend request.
func TestVisitorLeavingClosesChannel(t *testing.T) {
	for name, reply := range map[string]string{
		"before headers": "",
		"quiet stream":   "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			received, closed := make(chan struct{}), make(chan struct{})
			visitors := tunnelTo(t, func(ch gossh.Channel, reqs <-chan *gossh.Request) {
				if _, err := http.ReadRequest(bufio.NewReader(ch)); err != nil {
					t.Errorf("agent read request: %v", err)
				}
				io.WriteString(ch, reply)
				close(received)
				gossh.DiscardRequests(reqs) // returns only when the channel closes
				close(closed)
			})
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			req, _ := http.NewRequestWithContext(ctx, "GET", visitors.URL, nil)
			if reply == "" {
				go func() { <-received; leave() }()
				if _, err := http.DefaultClient.Do(req); err == nil {
					t.Fatal("got a response to an unanswered request")
				}
			} else {
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if _, err := io.ReadFull(resp.Body, make([]byte, 5)); err != nil {
					t.Fatal(err)
				}
				leave()
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("channel still open 5s after the visitor left")
			}
		})
	}
}

// TestPatientVisitorGetsSlowResponse: a visitor who posts a body and waits must
// not be mistaken for one who left.
func TestPatientVisitorGetsSlowResponse(t *testing.T) {
	visitors := tunnelTo(t, func(ch gossh.Channel, reqs <-chan *gossh.Request) {
		defer ch.Close()
		gone := make(chan struct{})
		go func() { gossh.DiscardRequests(reqs); close(gone) }()
		req, err := http.ReadRequest(bufio.NewReader(ch))
		if err != nil {
			t.Errorf("agent read request: %v", err)
			return
		}
		body, _ := io.ReadAll(req.Body)
		select {
		case <-gone:
			t.Error("channel closed while the visitor was waiting")
		case <-time.After(300 * time.Millisecond):
		}
		(&http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1, ContentLength: int64(len(body)),
			Body: io.NopCloser(strings.NewReader(string(body)))}).Write(ch)
	})
	resp, err := http.Post(visitors.URL, "text/plain", strings.NewReader("echo"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "echo" {
		t.Fatalf("body %q, err %v", body, err)
	}
}

// TestHalfClosedVisitorNeverGetsFalseSuccess: net/http reports a visitor who only
// closed their sending side as gone. They are still reading, so what they must
// not get is an invented empty 200 or a partial body that looks complete.
func TestHalfClosedVisitorNeverGetsFalseSuccess(t *testing.T) {
	for name, reply := range map[string]string{
		"before headers": "",
		"mid body":       "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
		"unknown length": "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello",
	} {
		t.Run(name, func(t *testing.T) {
			received := make(chan struct{})
			visitors := tunnelTo(t, func(ch gossh.Channel, reqs <-chan *gossh.Request) {
				if _, err := http.ReadRequest(bufio.NewReader(ch)); err != nil {
					t.Errorf("agent read request: %v", err)
				}
				io.WriteString(ch, reply)
				close(received)
				gossh.DiscardRequests(reqs)
			})
			conn, err := net.Dial("tcp", visitors.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
			br := bufio.NewReader(conn)
			var resp *http.Response
			if reply != "" {
				if resp, err = http.ReadResponse(br, nil); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(resp.Body, make([]byte, 5)); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-received:
			case <-time.After(5 * time.Second):
				t.Fatal("request never reached the agent")
			}
			if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if resp == nil {
				if resp, err = http.ReadResponse(br, nil); err == nil {
					t.Fatalf("got an invented %s", resp.Status)
				}
			} else if _, err = io.ReadAll(resp.Body); err == nil {
				t.Fatal("partial body ended as if complete")
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				t.Fatal("connection left open")
			}
		})
	}
}

// TestQuietStreamHeadersArrive: a stream that has nothing to say yet has still
// been answered, and the visitor has to be able to see that.
func TestQuietStreamHeadersArrive(t *testing.T) {
	visitors := tunnelTo(t, func(ch gossh.Channel, reqs <-chan *gossh.Request) {
		if _, err := http.ReadRequest(bufio.NewReader(ch)); err != nil {
			t.Errorf("agent read request: %v", err)
		}
		io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
		gossh.DiscardRequests(reqs)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", visitors.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("no headers while the stream was quiet: %v", err)
	}
	resp.Body.Close()
}

// TestFailedDownloadOverHTTP10: HTTP/1.0 ends a body by closing, so once headers
// are out a failure looks like the end. One that comes before any body must
// therefore never reach the visitor as a response at all.
func TestFailedDownloadOverHTTP10(t *testing.T) {
	visitors := tunnelTo(t, func(ch gossh.Channel, _ <-chan *gossh.Request) {
		if _, err := http.ReadRequest(bufio.NewReader(ch)); err != nil {
			t.Errorf("agent read request: %v", err)
		}
		io.WriteString(ch, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n")
		ch.Close()
	})
	conn, err := net.Dial("tcp", visitors.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET / HTTP/1.0\r\nHost: example.test\r\n\r\n")
	if got, err := io.ReadAll(conn); err != nil || len(got) > 0 {
		t.Fatalf("got %q, err %v; want the connection closed without a response", got, err)
	}
}
