package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jclement/gatecrash/internal/protocol"
)

// handleHTTPChannel processes an incoming HTTP request from the server.
func (c *Client) handleHTTPChannel(newCh gossh.NewChannel) {
	// Parse channel extra data
	var data protocol.HTTPChannelData
	if err := gossh.Unmarshal(newCh.ExtraData(), &data); err != nil {
		slog.Error("failed to parse HTTP channel data", "error", err)
		newCh.Reject(gossh.ConnectionFailed, "invalid channel data")
		return
	}

	ch, reqs, err := newCh.Accept()
	if err != nil {
		slog.Error("failed to accept HTTP channel", "error", err)
		return
	}
	defer ch.Close()
	ctx, cancel := channelContext(reqs)
	defer cancel()

	c.serveTunneledRequest(ctx, ch, bufio.NewReader(ch), data)
}

// channelContext discards a channel's requests and returns a context that ends
// when the channel is fully closed: the edge closed it because the visitor left,
// or the whole connection died. x/crypto closes reqs only then. The edge's
// CloseWrite, which marks the end of every ordinary request body, arrives as EOF
// on reads and does not touch reqs, so it cannot be mistaken for a departure.
func channelContext(reqs <-chan *gossh.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer cancel()
		gossh.DiscardRequests(reqs)
	}()
	return ctx, cancel
}

// serveTunneledRequest forwards one HTTP request that arrived on an SSH channel
// to the local backend and writes the response back onto it.
//
// Both channel types converge here. They differ only in how the request metadata
// reached us: in the channel-open ExtraData for a channel the server opened on
// demand, or as a prelude already consumed from br for a pre-opened warm one. br
// must be the reader the prelude was read from, since it may hold buffered
// request bytes.
//
// ctx ends when the channel closes, which abandons the backend request. Without
// that, a visitor who left while the backend was quiet (a long poll, an idle
// event stream) left the request running in the backend indefinitely.
func (c *Client) serveTunneledRequest(ctx context.Context, ch gossh.Channel, br *bufio.Reader, data protocol.HTTPChannelData) {
	start := time.Now()
	// One request must not take down every other one this process is carrying.
	defer func() {
		if p := recover(); p != nil {
			slog.Error("panic serving request", "method", data.Method, "host", data.Host,
				"panic", p, "stack", string(debug.Stack()))
		}
	}()

	// Read the HTTP request from the channel
	req, err := http.ReadRequest(br)
	if err != nil {
		if err == io.EOF || ctx.Err() != nil {
			logAbandoned(data, start) // closed before the request was sent
			return
		}
		slog.Error("failed to read request from channel", "error", err)
		writeErrorResponse(ch, http.StatusBadGateway, "failed to read request")
		return
	}
	defer req.Body.Close()

	// The request only arrives once the edge has pushed it down the tunnel, so
	// this first span is essentially the edge→here network leg. Splitting it out
	// is what makes the total interpretable: a request that is slow here is slow
	// on the wire, not in the backend.
	requestRead := time.Now()

	// Inject standard forwarding headers
	// The edge is the first hop, so anything already here is the visitor's claim.
	req.Header.Set("X-Forwarded-For", data.RemoteAddr)

	if data.TLS {
		req.Header.Set("X-Forwarded-Proto", "https")
	} else {
		req.Header.Set("X-Forwarded-Proto", "http")
	}

	req.Header.Set("X-Forwarded-Host", data.Host)
	req.Header.Set("X-Real-IP", data.RemoteAddr)
	req.Header.Set("X-Request-Id", data.RequestID)

	// Resolve target based on incoming hostname (route map or default)
	targetAddr, targetScheme, tlsMode := c.resolveTarget(data.Host)

	// Rewrite the request URL to target the local service
	req.URL, err = backendURL(targetScheme, targetAddr, data.URI)
	if err != nil {
		slog.Warn("refused request target", "host", data.Host, "from", data.RemoteAddr, "error", err)
		writeErrorResponse(ch, http.StatusBadRequest, "bad request target")
		return
	}
	req.RequestURI = "" // Must be empty for http.Client

	// Host header handling
	if data.PreserveHost {
		// Keep original Host header from the public request
		req.Host = data.Host
	} else {
		// Rewrite Host to target address (default)
		req.Host = targetAddr
	}

	// WebSocket / upgrade requests must bypass http.Client because Go's
	// transport strips hop-by-hop headers (Connection, Upgrade). Dial the
	// backend directly and do raw bidirectional piping.
	if isUpgradeRequest(req) {
		c.handleUpgrade(ctx, ch, br, req, data)
		return
	}

	// Forward to local target
	resp, err := c.clientFor(tlsMode).Do(req.WithContext(ctx))
	if err != nil {
		if ctx.Err() != nil {
			logAbandoned(data, start)
			return
		}
		slog.Error("target request failed",
			"target", targetAddr,
			"method", data.Method,
			"uri", data.URI,
			"error", err,
		)
		writeErrorResponse(ch, http.StatusBadGateway, "target unreachable")
		return
	}
	defer resp.Body.Close()

	backendDone := time.Now()

	// Write response back through the channel, joining the header block into a
	// single SSH packet instead of the dozen-plus that Response.Write would emit.
	// Body writes still pass straight through, so streaming is unaffected.
	hw := &headerCoalescingWriter{dst: ch}
	if err := resp.Write(hw); err != nil {
		// A failed write means the channel is gone, which the write can notice
		// before ctx does. Otherwise the backend failed, unless ctx stopped it.
		if hw.failed || ctx.Err() != nil {
			logAbandoned(data, start)
			return
		}
		slog.Error("failed to write response to channel", "error", err)
		return
	}
	if err := hw.Close(); err != nil {
		logAbandoned(data, start)
		return
	}

	// Note this span measures handing the response to the SSH transport, not its
	// arrival at the edge: the per-channel window is 2MB, so anything smaller
	// returns as soon as the bytes are queued. It goes up when the response is
	// large enough to wait on flow control, or when another channel on this
	// connection is saturating the uplink.
	writeDone := time.Now()

	readMS := requestRead.Sub(start).Milliseconds()
	backendMS := backendDone.Sub(requestRead).Milliseconds()
	writeMS := writeDone.Sub(backendDone).Milliseconds()
	elapsed := writeDone.Sub(start)

	// Compute response size from Content-Length or estimate
	respSize := resp.ContentLength
	if respSize < 0 {
		respSize = 0
	}

	slog.Debug("request",
		"method", data.Method,
		"uri", data.URI,
		"host", data.Host,
		"status", resp.StatusCode,
		"size", respSize,
		"duration", elapsed.Round(time.Millisecond),
		"read_ms", readMS,
		"backend_ms", backendMS,
		"write_ms", writeMS,
		"from", data.RemoteAddr,
	)

	// Log at info level with less detail for non-debug
	if slog.Default().Enabled(context.Background(), slog.LevelInfo) && !slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		statusStr := fmt.Sprintf("%d", resp.StatusCode)
		if resp.StatusCode >= 400 {
			statusStr = fmt.Sprintf("%d!", resp.StatusCode)
		}
		slog.Info(fmt.Sprintf("%s %s → %s", data.Method, truncateURI(data.URI), statusStr),
			"host", data.Host,
			"ms", elapsed.Milliseconds(),
			"read_ms", readMS,
			"backend_ms", backendMS,
			"write_ms", writeMS,
		)
	}
}

// backendURL joins a visitor's request target to the backend's address. The
// target must be a path, or it could change what the address means.
func backendURL(scheme, addr, target string) (*url.URL, error) {
	if !strings.HasPrefix(target, "/") {
		return nil, fmt.Errorf("target %q is not a path", truncateURI(target))
	}
	return url.Parse(scheme + "://" + addr + target)
}

// logAbandoned records a request whose channel closed before its response was
// complete. That is routine (a closed tab, a cancelled fetch), so not an error,
// but it is logged at info like any finished request: a long-lived request that
// only ever ends this way would otherwise never appear in the log at all.
func logAbandoned(data protocol.HTTPChannelData, start time.Time) {
	slog.Info(fmt.Sprintf("%s %s → abandoned", data.Method, truncateURI(data.URI)),
		"host", data.Host,
		"ms", time.Since(start).Milliseconds(),
	)
}

// upgradeSetupTimeout bounds connecting to an upgrade backend, and separately its
// TLS handshake. A backend that accepts and then says nothing would otherwise
// hold the channel for good.
const upgradeSetupTimeout = 10 * time.Second

// handleUpgrade dials the backend directly and pipes the raw connection
// through the SSH channel. This preserves hop-by-hop headers (Connection,
// Upgrade) that http.Client would strip.
// br must be the reader the request was parsed from. It can already hold bytes
// that arrived behind the request headers, and those bytes belong to the
// upgraded stream — piping from the raw channel instead would silently drop
// them. The edge side has always done this correctly (it hands its own buffered
// reader to the copy); this is the client side catching up.
//
// ctx abandons the setup, up to and including sending the request. Once the pipe
// is running the channel's own EOF ends it, after anything still buffered has
// been delivered.
func (c *Client) handleUpgrade(ctx context.Context, ch gossh.Channel, br *bufio.Reader, req *http.Request, data protocol.HTTPChannelData) {
	start := time.Now()
	target, _, tlsMode := c.resolveTarget(data.Host)

	var conn net.Conn
	var err error

	conn, err = (&net.Dialer{Timeout: upgradeSetupTimeout}).DialContext(ctx, "tcp", target)
	if err != nil {
		if ctx.Err() != nil {
			logAbandoned(data, start)
			return
		}
		slog.Error("upgrade: failed to connect to target",
			"target", target,
			"error", err,
		)
		writeErrorResponse(ch, http.StatusBadGateway, "target unreachable")
		return
	}
	defer conn.Close()
	rawConn := conn
	stopWatching := context.AfterFunc(ctx, func() { rawConn.Close() })
	defer stopWatching()

	// Wrap with TLS if the target requires it
	if tlsMode != "" {
		serverName, _, _ := net.SplitHostPort(target)
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: tlsMode == "tls-insecure",
		})
		hsCtx, cancel := context.WithTimeout(ctx, upgradeSetupTimeout)
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				logAbandoned(data, start)
				return
			}
			slog.Error("upgrade: TLS handshake failed",
				"target", target,
				"error", err,
			)
			writeErrorResponse(ch, http.StatusBadGateway, "TLS handshake failed")
			return
		}
		conn = tlsConn
	}

	// Write raw HTTP request to backend (preserves Connection: Upgrade, etc.)
	if err := req.Write(conn); err != nil {
		if ctx.Err() != nil {
			logAbandoned(data, start)
			return
		}
		slog.Error("upgrade: failed to write request to target",
			"target", target,
			"error", err,
		)
		writeErrorResponse(ch, http.StatusBadGateway, "target write failed")
		return
	}

	stopWatching()

	slog.Info("upgrade",
		"uri", data.URI,
		"host", data.Host,
		"target", target,
		"from", data.RemoteAddr,
	)

	// Bidirectional pipe: backend response + frames flow through the SSH channel
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(conn, br) // SSH channel (incl. anything already buffered) → backend
		conn.Close()      // unblock the other goroutine
		done <- struct{}{}
	}()
	go func() {
		io.Copy(ch, conn) // backend → SSH channel
		if cw, ok := ch.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

// isUpgradeRequest checks if the request contains a Connection: Upgrade header.
func isUpgradeRequest(r *http.Request) bool {
	for _, v := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(v), "upgrade") {
			return true
		}
	}
	return false
}

func writeErrorResponse(w io.Writer, status int, msg string) {
	resp := &http.Response{
		StatusCode: status,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{"Content-Type": {"text/plain"}},
		Body:       io.NopCloser(strings.NewReader(msg)),
	}
	resp.Write(w)
}

func truncateURI(uri string) string {
	if len(uri) > 60 {
		return uri[:57] + "..."
	}
	return uri
}

// headerTerminator ends the HTTP header block.
var headerTerminator = []byte("\r\n\r\n")

// maxBufferedHeader bounds how much we will hold while looking for the end of
// the header block, so a backend that never sends one cannot grow this buffer
// without limit. Past it we give up coalescing and stream straight through.
const maxBufferedHeader = 64 * 1024

// headerCoalescingWriter joins an HTTP response's header block into a single
// Write, then gets out of the way.
//
// http.Response.Write emits the status line, each transfer header, and each
// header line as separate Writes — a dozen or more for a typical response. Every
// Write on an ssh.Channel becomes its own SSH packet: encrypted, pushed through
// the transport's single write mutex, and flushed as its own syscall and TCP
// segment. Coalescing the header block turns that into one packet.
//
// It deliberately buffers ONLY up to the end of the headers. Wrapping the whole
// response in a bufio.Writer would be simpler and would re-break Server-Sent
// Events by holding body chunks, which is the bug this codebase just fixed.
type headerCoalescingWriter struct {
	dst  io.Writer
	buf  []byte
	done bool // header block emitted; everything after streams through

	failed bool // dst refused a write
}

// emit writes to dst, remembering a failure so that the caller can tell a lost
// destination from a source that broke.
func (w *headerCoalescingWriter) emit(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	w.failed = w.failed || err != nil
	return n, err
}

func (w *headerCoalescingWriter) Write(p []byte) (int, error) {
	if w.done {
		return w.emit(p)
	}
	w.buf = append(w.buf, p...)

	end := bytes.Index(w.buf, headerTerminator)
	if end < 0 {
		if len(w.buf) > maxBufferedHeader {
			// No header terminator in sight; stop buffering rather than grow.
			if err := w.flushBuffered(); err != nil {
				return 0, err
			}
		}
		return len(p), nil
	}

	// Emit the header block as one write, then whatever body bytes arrived with
	// it as a second — never merged, so a first SSE event is not held back.
	end += len(headerTerminator)
	if _, err := w.emit(w.buf[:end]); err != nil {
		return 0, err
	}
	rest := w.buf[end:]
	w.done, w.buf = true, nil
	if len(rest) > 0 {
		if _, err := w.emit(rest); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// flushBuffered emits anything still held and switches to pass-through.
func (w *headerCoalescingWriter) flushBuffered() error {
	w.done = true
	if len(w.buf) == 0 {
		return nil
	}
	buf := w.buf
	w.buf = nil
	_, err := w.emit(buf)
	return err
}

// Close flushes a header block that was never terminated, so a malformed
// response is still relayed rather than silently swallowed.
func (w *headerCoalescingWriter) Close() error {
	if w.done {
		return nil
	}
	return w.flushBuffered()
}
