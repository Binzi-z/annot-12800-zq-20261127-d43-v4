package fixture

import (
	"net"
	"runtime"
	"testing"
	"time"
)

// TestTransportRoundTrip 在两种传输上各做一次真实的监听/拨号/双向消息往返。
func TestTransportRoundTrip(t *testing.T) {
	cases := []struct {
		network string
		address string
	}{
		{"tcp", "127.0.0.1:0"},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases, struct{ network, address string }{"pipe", `\\.\pipe\fixture-go-test-roundtrip`})
	}
	for _, tc := range cases {
		t.Run(tc.network, func(t *testing.T) {
			ln, err := ListenTransport(tc.network, tc.address)
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()
			addr := ln.Addr().String()

			acceptCh := make(chan net.Conn, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					t.Errorf("accept: %v", err)
					acceptCh <- nil
					return
				}
				acceptCh <- c
			}()

			cli, err := dialWithRetry(tc.network, addr, 5*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer cli.Close()
			srv := <-acceptCh
			if srv == nil {
				t.Fatal("server side got no connection")
			}
			defer srv.Close()

			if err := WriteMessage(srv, Message{Type: "legacy-freeze", Legacy: LegacyFixture()}); err != nil {
				t.Fatal(err)
			}
			got, err := ReadMessage(cli)
			if err != nil {
				t.Fatal(err)
			}
			if got.Type != "legacy-freeze" || len(got.Legacy) != 2 {
				t.Fatalf("unexpected message: %+v", got)
			}
			if err := WriteMessage(cli, Message{Type: "done"}); err != nil {
				t.Fatal(err)
			}
			got2, err := ReadMessage(srv)
			if err != nil {
				t.Fatal(err)
			}
			if got2.Type != "done" {
				t.Fatalf("unexpected reply: %+v", got2)
			}
		})
	}
}
