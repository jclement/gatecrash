package client

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jclement/gatecrash/internal/protocol"
)

// TestHostileTargetNeverLeavesBackend: the agent checks the target for itself
// rather than relying on the edge to have done so.
func TestHostileTargetNeverLeavesBackend(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the agent was steered to a host that is not its backend")
	}))
	defer other.Close()
	c := clientFor(t, func(http.ResponseWriter, *http.Request) {})
	conn, _, agent := sshPair(t)
	opens := agent.HandleChannelOpen(protocol.ChannelHTTP)
	go func() {
		for newCh := range opens {
			go c.handleHTTPChannel(newCh)
		}
	}()
	for target, want := range map[string]int{
		"a:b:c@" + other.Listener.Addr().String() + "/": 400,
		"*":      400,
		"/?#%zz": 400,
		"/":      200,
	} {
		for _, upgrade := range []string{"", "Connection: Upgrade\r\nUpgrade: websocket\r\n"} {
			data := testRequestData
			data.URI = target
			ch, reqs, err := conn.OpenChannel(protocol.ChannelHTTP, gossh.Marshal(data))
			if err != nil {
				t.Fatal(err)
			}
			go gossh.DiscardRequests(reqs)
			io.WriteString(ch, "GET / HTTP/1.1\r\nHost: example.test\r\n"+upgrade+"\r\n")
			resp, err := http.ReadResponse(bufio.NewReader(ch), nil)
			if err != nil {
				t.Fatalf("%q: %v", target, err)
			}
			if resp.StatusCode != want {
				t.Errorf("%q: got %d, want %d", target, resp.StatusCode, want)
			}
			ch.Close()
		}
	}
}
