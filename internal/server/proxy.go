package server

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jclement/gatecrash/internal/protocol"
)

// maxRequestMetadata bounds what a visitor can put into a channel-open message.
// The SSH library drops the whole connection over a packet larger than 256KB,
// and every other request on that tunnel with it.
const maxRequestMetadata = 128 * 1024

// proxyHTTP forwards an HTTP request through the SSH tunnel to the client.
func (s *Server) proxyHTTP(w http.ResponseWriter, r *http.Request, tunnel *TunnelState) {
	// Checked here as well as in the agent, because older agents do not check.
	// The parse is the agent's own, which is stricter than net/http's.
	if _, err := url.Parse("http://backend" + r.RequestURI); err != nil || !strings.HasPrefix(r.RequestURI, "/") {
		http.Error(w, "request target must be a valid path", http.StatusBadRequest)
		return
	}
	if len(r.RequestURI)+len(r.Host)+len(r.Method) > maxRequestMetadata {
		http.Error(w, "request target too long", http.StatusRequestURITooLong)
		return
	}

	conn, connState, releaseConn := tunnel.AcquireConnState()
	defer releaseConn()
	if conn == nil {
		http.Error(w, "tunnel offline", http.StatusBadGateway)
		return
	}

	tunnel.Metrics.ActiveConns.Add(1)
	defer tunnel.Metrics.ActiveConns.Add(-1)
	tunnel.Metrics.RequestCount.Add(1)
	tunnel.Metrics.LastRequestAt.Store(time.Now())

	// Extract client IP (strip port)
	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(clientIP); err == nil {
		clientIP = host
	}

	sanitizeForwardedHeaders(r)

	data := protocol.HTTPChannelData{
		RequestID:    uuid.NewString(),
		Method:       r.Method,
		URI:          r.RequestURI,
		Host:         r.Host,
		RemoteAddr:   clientIP,
		TLS:          r.TLS != nil,
		PreserveHost: tunnel.PreservesHost(),
	}

	// Prefer a channel the client pre-opened and parked. Opening one on demand
	// costs a CHANNEL_OPEN/CONFIRMATION exchange before a single request byte can
	// be written — a full edge↔client round trip on every request, which is about
	// half the latency floor of a small request. Clients too old to offer warm
	// channels leave the pool empty, so ch is nil for them and the on-demand path
	// below runs exactly as it always has.
	ch := takeWarmChannel(connState)
	warm := ch != nil
	if ch != nil {
		// The metadata that the on-demand path passes in the channel-open
		// ExtraData has to travel on the channel here, because the channel was
		// opened before this request existed. (It could not be added to the
		// ExtraData of the existing channel type in any case: gossh.Unmarshal
		// rejects trailing bytes, so an older client would fail every request.)
		if err := protocol.WriteHTTPPrelude(ch, &data); err != nil {
			// A parked channel that will not take a write is no longer usable —
			// the client went away, or this pool entry is stale. Drop it and open
			// one on demand rather than fail a request that can still succeed.
			slog.Debug("warm channel unusable, falling back to on-demand open",
				"tunnel", tunnel.ID, "error", err)
			ch.Close()
			ch, warm = nil, false
		}
	}

	if ch == nil {
		payload := marshalHTTPChannelData(&data)

		var reqs <-chan *gossh.Request
		var err error
		ch, reqs, err = openChannelTimeout(conn, protocol.ChannelHTTP, payload, channelOpenTimeout)
		if err != nil {
			// A 15s channel-open timeout means the SSH transport is dead (half-open).
			// Evict it from the pool FIRST so no concurrent request picks it, then
			// close it: that unblocks the parked OpenChannel goroutine and forces the
			// client to reconnect cleanly instead of lingering as an unusable zombie.
			// A refusal is an answer, so the transport is fine and stays.
			if !channelRefused(err) {
				tunnel.RemoveClient(conn)
				conn.Close()
			}
			slog.Error("failed to open HTTP channel", "tunnel", tunnel.ID, "error", err)
			http.Error(w, "tunnel unavailable", http.StatusBadGateway)
			return
		}
		go gossh.DiscardRequests(reqs)
	}
	defer ch.Close()

	// Close the channel the moment the visitor leaves. Everything below blocks on
	// the tunnel, not on the visitor, so a response that is quiet (an idle event
	// stream, a long poll, a slow query) would otherwise be waited on for as long
	// as the backend cared to hold it, and the backend would never learn that
	// nobody was listening. The close is what tells the client agent to abandon
	// its backend request.
	stopWatching := context.AfterFunc(r.Context(), func() { ch.Close() })
	defer stopWatching()

	// Write the HTTP request in wire format to the channel
	cw := &countingWriter{w: ch}
	if err := r.Write(cw); err != nil {
		abortIfVisitorLeft(r, tunnel.ID)
		slog.Error("failed to write request to tunnel", "tunnel", tunnel.ID, "error", err)
		http.Error(w, "tunnel write failed", http.StatusBadGateway)
		return
	}
	tunnel.Metrics.BytesIn.Add(cw.n)

	// Only signal end-of-request for non-upgrade requests. Upgrade requests
	// (WebSocket) need the channel to remain bidirectional.
	upgrade := isUpgradeRequest(r)
	if !upgrade {
		if cw, ok := ch.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}

	// Read response from channel. Keep the bufio.Reader so any data buffered
	// beyond the HTTP headers (e.g. WebSocket frames) isn't lost.
	chReader := bufio.NewReader(ch)
	resp, err := http.ReadResponse(chReader, r)
	if err != nil {
		abortIfVisitorLeft(r, tunnel.ID)
		slog.Error("failed to read response from tunnel", "tunnel", tunnel.ID, "error", err)
		http.Error(w, "tunnel read failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Check for WebSocket upgrade
	if isWebSocketUpgrade(resp) {
		// From here the hijacked connection's own copy loops notice either side
		// leaving; net/http stops watching the visitor once it is hijacked.
		stopWatching()
		s.handleWebSocketUpgrade(w, ch, chReader, resp)
		return
	}

	// Copy response headers, minus hop-by-hop ones. The backend speaks HTTP/1.1
	// to the client agent, but the visitor may be on HTTP/2, where
	// connection-specific headers (Connection, Keep-Alive, ...) are forbidden
	// (RFC 9113 §8.2.2) and strict clients reject the whole response.
	removeHopByHopHeaders(resp.Header)
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	// Send the headers of an open-ended response now. An event stream may have
	// nothing to say for minutes, and until its headers arrive the visitor cannot
	// tell it from a request that was never answered, so they give up and retry.
	//
	// Not for HTTP/1.0, where the close that reports a failure is also how a body
	// ends, so a download that then failed would pass for an empty success. Nor
	// without a type, which net/http can only infer from the first bytes.
	openEnded := resp.ContentLength < 0 && resp.Header.Get("Content-Type") != ""
	if openEnded && r.ProtoAtLeast(1, 1) && r.Method != http.MethodHead {
		http.NewResponseController(w).Flush()
	}

	// Stream response body with byte counting.
	n, copyErr := flushingCopy(w, resp.Body)
	tunnel.Metrics.BytesOut.Add(n)

	// A body with neither a length nor chunking ends when the channel does, so our
	// own closing of the channel reads as a normal end rather than an error.
	if copyErr == nil && resp.ContentLength < 0 && len(resp.TransferEncoding) == 0 {
		abortIfVisitorLeft(r, tunnel.ID)
	}

	// A read failure here means the backend promised more body than it delivered
	// (its keep-alive connection closed mid-response, say). The status line and
	// headers are already on the wire, so this cannot be turned into a 502 — and
	// staying silent is worse than it looks: on a chunked response net/http would
	// terminate the stream cleanly, handing the visitor a short body that parses
	// as a complete, successful reply. Abort the connection so it surfaces as the
	// transport error it is. A write failure needs none of this: it just means the
	// visitor hung up, which is routine on any streamed or cancelled request.
	var srcErr *sourceError
	if errors.As(copyErr, &srcErr) {
		// Closing the channel on departure cuts the body short too, by design.
		abortIfVisitorLeft(r, tunnel.ID)
		slog.Error("truncated response body from tunnel",
			"tunnel", tunnel.ID,
			"uri", data.URI,
			"host", data.Host,
			"bytes_out", n,
			"error", srcErr,
		)
		panic(http.ErrAbortHandler)
	}

	slog.Debug("http request proxied",
		"tunnel", tunnel.ID,
		"method", data.Method,
		"uri", data.URI,
		"host", data.Host,
		"status", resp.StatusCode,
		"bytes_out", n,
		"from", clientIP,
		// Whether this request skipped the channel-open round trip. A tunnel
		// showing warm=false for everything is talking to a client too old to
		// pre-open channels, or draining its pool faster than it refills.
		"warm", warm,
	)
}

// sanitizeForwardedHeaders drops what a visitor has no business telling the
// backend. This is the first hop, so an inbound address chain is only a claim,
// and Connection may name headers for the backend to discard.
func sanitizeForwardedHeaders(r *http.Request) {
	r.Header.Del("X-Forwarded-For")
	r.Header.Del("X-Forwarded-Port")
	r.Header.Del("Forwarded")
	if isUpgradeRequest(r) {
		r.Header.Set("Connection", "Upgrade")
	} else {
		r.Header.Del("Connection")
	}
}

// abortIfVisitorLeft drops the visitor's connection if they have gone, in which
// case a tunnel error is our own closing of the channel rather than a fault.
//
// It must abort, not return. net/http also reports a visitor who only closed
// their sending side as gone, and one of those is still reading: returning would
// hand them an empty 200, or a cleanly ended partial body, as if it were real.
func abortIfVisitorLeft(r *http.Request, tunnelID string) {
	if r.Context().Err() == nil {
		return
	}
	slog.Debug("visitor left before the response finished",
		"tunnel", tunnelID, "method", r.Method, "uri", r.RequestURI, "host", r.Host)
	panic(http.ErrAbortHandler)
}

// handleWebSocketUpgrade hijacks the connection for bidirectional streaming.
func (s *Server) handleWebSocketUpgrade(w http.ResponseWriter, ch gossh.Channel, chReader *bufio.Reader, resp *http.Response) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack not supported", http.StatusInternalServerError)
		return
	}

	clientConn, buf, err := hj.Hijack()
	if err != nil {
		slog.Error("websocket hijack failed", "error", err)
		return
	}
	defer clientConn.Close()
	setTCPKeepAlive(clientConn, 30*time.Second)

	resp.Write(buf)
	buf.Flush()

	done := make(chan struct{}, 2)
	go func() {
		io.Copy(ch, clientConn) // public client → tunnel
		if cw, ok := ch.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		// tunnel → public client. Use a write deadline so a public peer that stops
		// reading (slow-reader / slowloris on the response) can't pin this goroutine
		// and the underlying SSH channel forever.
		copyWithWriteTimeout(clientConn, chReader, streamWriteIdleTimeout)
		clientConn.Close() // unblock the other goroutine
		done <- struct{}{}
	}()
	<-done
	<-done
}

// flushingCopy is io.Copy that flushes dst after every chunk, so a response the
// backend produces incrementally (Server-Sent Events, chunked JSON, long-poll,
// streamed progress output) reaches the visitor as it is produced.
//
// Without the flush, net/http's ResponseWriter holds written bytes in its ~2KB
// buffer until enough accumulate or the handler returns — so an SSE stream, whose
// whole point is that it never ends, stays invisible in the browser indefinitely.
// Flushing per chunk rather than per write keeps the syscall cost negligible:
// io.Copy-sized reads mean one flush per 32KB on a bulk download.
func flushingCopy(dst io.Writer, src io.Reader) (int64, error) {
	flusher, _ := dst.(http.Flusher)
	buf := make([]byte, 32*1024)
	var total int64
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[:nr])
			total += int64(nw)
			if ew != nil {
				return total, ew
			}
			if nw < nr {
				return total, io.ErrShortWrite
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, &sourceError{err: er}
		}
	}
}

// sourceError marks a copy failure that came from READING the source — for
// proxyHTTP, the tunnelled response body — as opposed to writing to the visitor.
// The two need opposite handling: a write failure just means the visitor hung up,
// which is routine, while a read failure means the backend's response was cut
// short and the visitor is about to be handed a truncated one.
type sourceError struct{ err error }

func (e *sourceError) Error() string { return e.err.Error() }
func (e *sourceError) Unwrap() error { return e.err }

// streamWriteIdleTimeout bounds how long a single write to a hijacked/streamed
// public connection may block before we give up on a stalled reader. It is a
// per-write idle bound, not a session cap: a quiet-but-healthy stream (e.g. an
// idle WebSocket with no data to send) is unaffected because the deadline is
// only armed immediately before each write.
const streamWriteIdleTimeout = 60 * time.Second

// copyWithWriteTimeout is io.Copy with an idle write deadline applied to dst when
// it supports SetWriteDeadline. If the peer stops draining its socket, the blocked
// write fails after `idle` instead of leaking the goroutine and its SSH channel.
func copyWithWriteTimeout(dst io.Writer, src io.Reader, idle time.Duration) (int64, error) {
	wc, _ := dst.(interface{ SetWriteDeadline(time.Time) error })
	buf := make([]byte, 32*1024)
	var total int64
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			if wc != nil {
				wc.SetWriteDeadline(time.Now().Add(idle))
			}
			nw, ew := dst.Write(buf[:nr])
			total += int64(nw)
			if ew != nil {
				return total, ew
			}
			if nw < nr {
				return total, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return total, nil
			}
			return total, er
		}
	}
}

// isUpgradeRequest checks whether the request asks for a protocol upgrade
// (e.g. WebSocket). Used to decide whether to keep the channel bidirectional.
func isUpgradeRequest(r *http.Request) bool {
	for _, v := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(v), "upgrade") {
			return true
		}
	}
	return false
}

func isWebSocketUpgrade(resp *http.Response) bool {
	return resp.StatusCode == http.StatusSwitchingProtocols &&
		strings.EqualFold(resp.Header.Get("Upgrade"), "websocket")
}

// countingWriter wraps an io.Writer and counts bytes written.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// marshalHTTPChannelData encodes HTTP channel extra data.
func marshalHTTPChannelData(d *protocol.HTTPChannelData) []byte {
	return gossh.Marshal(struct {
		RequestID    string
		Method       string
		URI          string
		Host         string
		RemoteAddr   string
		TLS          bool
		PreserveHost bool
	}{
		RequestID:    d.RequestID,
		Method:       d.Method,
		URI:          d.URI,
		Host:         d.Host,
		RemoteAddr:   d.RemoteAddr,
		TLS:          d.TLS,
		PreserveHost: d.PreserveHost,
	})
}

// hopByHopHeaders are connection-level headers (RFC 9110 §7.6.1) that must not
// be forwarded by a proxy. Mirrors the list used by httputil.ReverseProxy.
var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// removeHopByHopHeaders strips hop-by-hop headers from h in place, including
// any header the Connection field itself names as connection-specific.
func removeHopByHopHeaders(h http.Header) {
	for _, f := range h["Connection"] {
		for _, name := range strings.Split(f, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}
