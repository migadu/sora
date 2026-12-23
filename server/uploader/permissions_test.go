package uploader

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestStoreLocallyFileAndDirectoryPermissions verifies that staged plaintext
// message bodies are written with 0600 permissions inside 0700 directories.
func TestStoreLocallyFileAndDirectoryPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions test")
	}
	baseDir := t.TempDir()
	w := &UploadWorker{path: baseDir}

	hash := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	accountID := int64(42)
	body := []byte("Subject: Confidential\r\n\r\nSecret body")

	stagedPath, err := w.StoreLocally(hash, accountID, body)
	if err != nil {
		t.Fatalf("StoreLocally: %v", err)
	}

	fileInfo, err := os.Stat(*stagedPath)
	if err != nil {
		t.Fatalf("Stat staged file: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("staged file %s has permissions %04o, want 0600", *stagedPath, perm)
	}

	dirInfo, err := os.Stat(filepath.Dir(*stagedPath))
	if err != nil {
		t.Fatalf("Stat account spool dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("account spool dir %s has permissions %04o, want 0700", filepath.Dir(*stagedPath), perm)
	}
}

// TestStagingDirectoriesOfEarlierVersionsAreMadePrivate: only the account directories are
// touched, not the configured path or anything else in it.
func TestStagingDirectoriesOfEarlierVersionsAreMadePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions test")
	}
	base := t.TempDir()
	want := map[string]os.FileMode{base: 0o750, filepath.Join(base, "42"): 0o700, filepath.Join(base, "other"): 0o755}
	for _, name := range []string{"42", "other"} {
		if err := os.Mkdir(filepath.Join(base, name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(base, 0o750); err != nil {
		t.Fatal(err)
	}
	(&UploadWorker{path: base}).makeStagingPrivate()
	for path, mode := range want {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != mode {
			t.Errorf("%s has permissions %04o, want %04o", path, got, mode)
		}
	}
}
