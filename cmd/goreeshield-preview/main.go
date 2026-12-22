//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/GoreeCloud/goreeshield/internal/preview"
)

func loadAssets(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}
	read := func(path string) ([]byte, error) {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 8*1024*1024 {
			return nil, errors.New("invalid built preview asset")
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		stat, err := f.Stat()
		if err != nil || !stat.Mode().IsRegular() {
			return nil, errors.New("invalid asset type")
		}
		b, err := io.ReadAll(io.LimitReader(f, 8*1024*1024+1))
		if err != nil || len(b) > 8*1024*1024 {
			return nil, errors.New("asset read refused")
		}
		return b, nil
	}
	root, err := os.Lstat(dir)
	if err != nil || !root.IsDir() {
		return nil, errors.New("built asset directory required")
	}
	files["/"], err = read(filepath.Join(dir, "index.html"))
	if err != nil {
		return nil, err
	}
	assetsDir := filepath.Join(dir, "assets")
	info, err := os.Lstat(assetsDir)
	if err != nil || !info.IsDir() {
		return nil, errors.New("built assets required")
	}
	entries, err := os.ReadDir(assetsDir)
	if err != nil || len(entries) > 32 {
		return nil, errors.New("invalid asset inventory")
	}
	total := len(files["/"])
	for _, entry := range entries {
		n := entry.Name()
		if !strings.HasSuffix(n, ".js") && !strings.HasSuffix(n, ".css") && !strings.HasSuffix(n, ".svg") {
			return nil, errors.New("unexpected built asset")
		}
		b, err := read(filepath.Join(assetsDir, n))
		if err != nil {
			return nil, err
		}
		total += len(b)
		if total > 8*1024*1024 {
			return nil, errors.New("assets exceed limit")
		}
		files["/assets/"+n] = b
	}
	return files, nil
}
func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("goreeshield-preview", flag.ContinueOnError)
	fs.SetOutput(out)
	dir := fs.String("assets", "", "required path to reviewed built React assets")
	port := fs.Int("port", 0, "loopback port; 0 chooses an available port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" || *port < 0 || *port > 65535 {
		return errors.New("invalid preview arguments")
	}
	files, err := loadAssets(*dir)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		return err
	}
	defer listener.Close()
	h, err := preview.New(listener.Addr().String(), files)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	fmt.Fprintf(out, "Synthetic preview: http://%s/ (local only; state resets on exit)\n", listener.Addr())
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}
func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "goreeshield-preview: startup or runtime failed")
		os.Exit(1)
	}
}
