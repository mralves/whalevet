package image

import (
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func TestImageExists(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/images/whalevet-injected/present:1/json":
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
			case "/images/whalevet-injected/gone:1/json":
				http.Error(w, `{"message":"No such image"}`, http.StatusNotFound)
			default:
				http.Error(w, "boom", http.StatusInternalServerError)
			}
		}),
	}
	go srv.Serve(ln) //nolint:errcheck
	t.Cleanup(func() { _ = srv.Close() })

	client := NewDockerClient(sock)
	cases := []struct {
		ref     string
		want    bool
		wantErr bool
	}{
		{"whalevet-injected/present:1", true, false},
		{"whalevet-injected/gone:1", false, false},
		{"whalevet-injected/broken:1", false, true},
	}
	for _, c := range cases {
		got, err := ImageExists(client, c.ref)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("ImageExists(%q) = %v, %v; want %v, err=%v", c.ref, got, err, c.want, c.wantErr)
		}
	}
}
