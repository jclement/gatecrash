package client

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jclement/gatecrash/internal/protocol"
)

// TestTLSModeIsPerTarget: a route's certificate checking follows the route, not
// the default target, for ordinary requests and upgrades alike.
func TestTLSModeIsPerTarget(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer backend.Close()
	host, portStr, _ := net.SplitHostPort(backend.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	for _, def := range []string{"", "tls", "tls-insecure"} {
		c := New(Config{TargetHost: host, TargetPort: port, TargetTLS: def, Routes: map[string]RouteTarget{
			"checked.test":  {Host: host, Port: port, TLS: "tls"},
			"insecure.test": {Host: host, Port: port, TLS: "tls-insecure"},
		}}, "test")
		conn, _, agent := sshPair(t)
		opens := agent.HandleChannelOpen(protocol.ChannelHTTP)
		go func() {
			for newCh := range opens {
				go c.handleHTTPChannel(newCh)
			}
		}()
		for route, want := range map[string]int{"checked.test": 502, "insecure.test": 200} {
			for _, upgrade := range []string{"", "Connection: Upgrade\r\nUpgrade: websocket\r\n"} {
				data := testRequestData
				data.Host, data.URI = route, "/"
				ch, reqs, err := conn.OpenChannel(protocol.ChannelHTTP, gossh.Marshal(data))
				if err != nil {
					t.Fatal(err)
				}
				go gossh.DiscardRequests(reqs)
				io.WriteString(ch, "GET / HTTP/1.1\r\nHost: x\r\n"+upgrade+"\r\n")
				resp, err := http.ReadResponse(bufio.NewReader(ch), nil)
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != want {
					t.Errorf("default %q, %s, upgrade %t: got %d, want %d", def, route, upgrade != "", resp.StatusCode, want)
				}
				ch.Close()
			}
		}
	}
}
