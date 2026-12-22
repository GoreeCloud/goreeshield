//go:build linux

package main

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func builtAssets(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "index.html"), "<html>synthetic</html>")
	write(t, filepath.Join(dir, "assets", "app.js"), "// synthetic")
	return dir
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunRejectsUnsafeArguments(t *testing.T) {
	dir := builtAssets(t)
	for _, args := range [][]string{
		{}, {"--assets", dir, "extra"}, {"--assets", dir, "--port", "-1"},
		{"--assets", dir, "--port", "65536"}, {"--assets", dir, "--host", "0.0.0.0"},
		{"--assets", filepath.Join(dir, "absent")},
	} {
		if err := run(args, io.Discard); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestServerStartsOnLoopbackAndStopsCleanly(t *testing.T) {
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := run([]string{"--assets", builtAssets(t)}, writer)
		_ = writer.Close()
		done <- err
	}()
	line, err := bufio.NewReader(reader).ReadString('\n')
	if err != nil {
		t.Fatal(err, <-done)
	}
	_, rest, ok := strings.Cut(line, "http://127.0.0.1:")
	if !ok {
		t.Fatal("not a loopback address", line)
	}
	port, _, _ := strings.Cut(rest, "/")
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(body, []byte("synthetic")) {
		t.Fatal(resp.StatusCode)
	}
	// run has installed its own SIGTERM handler, so this stops only the server.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
}
