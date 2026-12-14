package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// a file the config names is read only when it is a regular file: a fifo, a device or a directory is an error
// at once, with no wait for a fifo's writer and no endless read
func TestReadFileSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// a reader still blocked in open is let go
		if w, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
	})
	link := filepath.Join(dir, "zero")
	if err := os.Symlink("/dev/zero", link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fifo, link, "/dev/zero", "/dev/null", dir} {
		done := make(chan error, 1)
		go func() {
			_, err := ReadFile(path)
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s: read", path)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: still reading", path)
		}
	}
	// a symlink to a regular file, the shape of every file in a mounted Secret or ConfigMap, is read
	real := filepath.Join(dir, "real")
	os.WriteFile(real, []byte("x"), 0o600)
	os.Symlink("real", filepath.Join(dir, "visible"))
	if data, err := ReadFile(filepath.Join(dir, "visible")); err != nil || string(data) != "x" {
		t.Errorf("%q %v", data, err)
	}
}
