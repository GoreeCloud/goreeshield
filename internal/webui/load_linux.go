//go:build linux

package webui

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Load reads a reviewed web build. It is a trusted build input, never an upload,
// but unexpected, linked or oversized files are still refused.
func Load(dir string) (map[string][]byte, error) {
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
