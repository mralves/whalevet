package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mralves/whalevet/internal/cache"
	"github.com/mralves/whalevet/internal/config"
)

// TestExecUpgradeHalfCloseKeepsOutput reproduces `docker exec -i` with piped
// stdin: the client half-closes its write side after sending input but keeps
// reading stdout/stderr. The tunnel must propagate the half-close to the daemon
// instead of closing the whole connection, or the daemon aborts the exec and
// all remaining output is lost.
func TestExecUpgradeHalfCloseKeepsOutput(t *testing.T) {
	dir := t.TempDir()
	dockerSock := filepath.Join(dir, "docker.sock")
	proxySock := filepath.Join(dir, "proxy.sock")

	daemonDone := make(chan struct{})
	ln, err := net.Listen("unix", dockerSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		defer close(daemonDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, req.Body) // exec start JSON
		_ = req.Body.Close()

		_, _ = io.WriteString(conn, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")

		// Wait for the daemon's read side to see stdin EOF before replying.
		// A full close from the proxy also produces EOF, but then this write
		// fails and the client never receives the output.
		_, _ = io.Copy(io.Discard, conn)
		_, _ = io.WriteString(conn, "STDOUT-AFTER-STDIN-EOF")
	}()

	p := NewHTTPProxy(&config.Config{
		Proxy: config.ProxyConfig{DockerSocket: dockerSock},
	}, nil, cache.New())
	pln, err := net.Listen("unix", proxySock)
	if err != nil {
		t.Fatal(err)
	}
	defer pln.Close()
	go func() {
		conn, err := pln.Accept()
		if err == nil {
			p.ServeConn(conn)
		}
	}()

	client, err := net.Dial("unix", proxySock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))

	raw := "POST /v1.57/exec/abc/start HTTP/1.1\r\n" +
		"Host: localhost\r\n" +
		"Connection: Upgrade\r\n" +
		"Upgrade: tcp\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 12\r\n\r\n" +
		`{"Detach":0}`
	if _, err := io.WriteString(client, raw); err != nil {
		t.Fatal(err)
	}

	// The Docker CLI half-closes after stdin EOF and keeps reading output.
	uc, ok := client.(*net.UnixConn)
	if !ok {
		t.Fatalf("client is %T, want *net.UnixConn", client)
	}
	if err := uc.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(client)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "STDOUT-AFTER-STDIN-EOF") {
		t.Fatalf("stdout after stdin EOF was lost; got %q", got)
	}
	select {
	case <-daemonDone:
	case <-time.After(5 * time.Second):
		t.Fatal("daemon handler did not finish")
	}
}
