//go:build linux

package choices

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestStoreRejectsFIFOWithoutBlocking(t *testing.T) {
	for _, name := range []string{"choices.json", ".choices.lock"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, name)
			if err := syscall.Mkfifo(path, 0600); err != nil {
				t.Fatal(err)
			}
			st := Store{Path: filepath.Join(root, "choices.json")}
			done := make(chan error, 1)
			go func() { _, err := st.Read(); done <- err }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("FIFO accepted")
				}
			case <-time.After(2 * time.Second):
				// Unblock a regressed reader without hanging the suite.
				fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
				if err == nil {
					syscall.Close(fd)
				}
				t.Fatal("FIFO prevented type validation")
			}
			info, err := os.Lstat(path)
			if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
				t.Fatal("unexpected FIFO modification")
			}
		})
	}
}
