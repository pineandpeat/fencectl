package sandbox

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type interruptedUpgrade struct {
	*httptest.ResponseRecorder
	conn net.Conn
}

func (w interruptedUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.conn == nil {
		return nil, nil, errors.New("client disconnected")
	}
	return w.conn, bufio.NewReadWriter(bufio.NewReader(w.conn), bufio.NewWriter(w.conn)), nil
}

func TestInterruptedConnectReleasesUpstream(t *testing.T) {
	for _, stage := range []string{"hijack", "shutdown", "response"} {
		t.Run(stage, func(t *testing.T) {
			service, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			deadline := time.Now().Add(5 * time.Second)
			if err := service.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			ep := &EgressProxy{AllowedHosts: []string{"127.0.0.1"}, AllowPrivate: true}
			w := interruptedUpgrade{ResponseRecorder: httptest.NewRecorder()}
			if stage != "hijack" {
				client, peer := net.Pipe()
				defer client.Close()
				defer peer.Close()
				_ = client.SetDeadline(deadline)
				w.conn = client
				if stage == "response" {
					_ = peer.Close()
				} else if err := ep.Close(); err != nil {
					t.Fatal(err)
				}
			}
			req := httptest.NewRequest(http.MethodConnect, service.Addr().String(), nil)
			ep.handleConnect(w, req)
			target, err := service.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			_ = target.SetDeadline(deadline)
			if n, err := target.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Errorf("upstream leaked or received data: n=%d err=%v", n, err)
			}
			if err := ep.Close(); err != nil {
				t.Fatal(err)
			}
			if len(ep.conns) != 0 {
				t.Error("partial tunnel retained")
			}
		})
	}
}
