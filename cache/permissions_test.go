package cache

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestCacheFileAndDirectoryPermissions verifies that cache directories are created
// with 0700 permissions and cached message bodies and SQLite shard databases are
// created with 0600 permissions.
func TestCacheFileAndDirectoryPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions test")
	}
	c, _ := newTestCache(t, 262144, 512)
	data, hash := randomDataAndHash(t, 128)
	if err := c.Put(hash, data); err != nil {
		t.Fatalf("Put: %v", err)
	}

	dataDirInfo, err := os.Stat(filepath.Join(c.basePath, DataDir))
	if err != nil {
		t.Fatalf("Stat DataDir: %v", err)
	}
	if perm := dataDirInfo.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("DataDir has permissions %04o, want 0700", perm)
	}

	dbPath := filepath.Join(c.basePath, "cache_index_00.db")
	dbInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("Stat cache_index_00.db: %v", err)
	}
	if perm := dbInfo.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("%s has permissions %04o, want 0600", dbPath, perm)
	}

	msgPath := c.GetPathForContentHash(hash)
	msgInfo, err := os.Stat(msgPath)
	if err != nil {
		t.Fatalf("Stat cached message: %v", err)
	}
	if perm := msgInfo.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("%s has permissions %04o, want 0600", msgPath, perm)
	}
}

// TestCacheUpgradeMakesExistingDirectoryPrivate: a cache an earlier version filled has a
// 0755 data directory with 0644 bodies and 0644 index files. Opening it closes them.
func TestCacheUpgradeMakesExistingDirectoryPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions test")
	}
	base := t.TempDir()
	dataDir := filepath.Join(base, DataDir)
	if err := os.Mkdir(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	index := shardIndexPath(base, 0)
	if err := os.WriteFile(index, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := New(base, 262144, 512, time.Hour, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for path, want := range map[string]os.FileMode{dataDir: 0o700, index: 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s has permissions %04o, want %04o", path, got, want)
		}
	}
}
