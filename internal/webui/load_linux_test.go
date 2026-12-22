//go:build linux

package webui

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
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

func TestLoadAssets(t *testing.T) {
	files, err := Load(builtAssets(t))
	if err != nil || len(files) != 2 || string(files["/assets/app.js"]) != "// synthetic" {
		t.Fatal(files, err)
	}
	for name, damage := range map[string]func(dir string) error{
		"missing index":   func(d string) error { return os.Remove(filepath.Join(d, "index.html")) },
		"source map":      func(d string) error { return os.WriteFile(filepath.Join(d, "assets", "app.js.map"), nil, 0o600) },
		"symlinked asset": func(d string) error { return os.Symlink("/etc/hostname", filepath.Join(d, "assets", "x.js")) },
		"fifo asset":      func(d string) error { return syscall.Mkfifo(filepath.Join(d, "assets", "x.js"), 0o600) },
		"nested folder":   func(d string) error { return os.Mkdir(filepath.Join(d, "assets", "x.js"), 0o700) },
		"oversized":       func(d string) error { return os.Truncate(filepath.Join(d, "assets", "app.js"), 8*1024*1024+1) },
	} {
		dir := builtAssets(t)
		if err := damage(dir); err != nil {
			t.Fatal(name, err)
		}
		if _, err := Load(dir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
