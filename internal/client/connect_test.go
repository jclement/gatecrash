package client

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestConnectGivesUpOnSilentServer: a server that accepts and then says nothing
// must not hold the client in the handshake. Cancelling stands in for the
// deadline, which is too long to wait for here.
func TestConnectGivesUpOnSilentServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Read(make([]byte, 64)) // the client's SSH identification
		cancel()
		<-time.After(10 * time.Second)
	}()
	c := New(Config{ServerAddr: ln.Addr().String(), Token: "t:s", HostKey: "SHA256:" + "AAAA"}, "test")
	done := make(chan error, 1)
	go func() { done <- c.connect(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("connected to a server that never spoke")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still in the handshake 5s after being cancelled")
	}
}
