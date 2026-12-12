package helper

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// The composition tests exercise the installed authority and its symlink
// policy. These fixtures supply only the directories/files the engine uses.
type testRoot string

func (r testRoot) Path() string { return string(r) }

func (r testRoot) Resolve(relative string, mustExist bool) (string, error) {
	switch relative {
	case "nginx", "revisions/operation-nginx/candidate.conf", "revisions/super-secret-token":
		name := filepath.Join(r.Path(), filepath.FromSlash(relative))
		if mustExist {
			if _, err := os.Lstat(name); err != nil {
				return "", err
			}
		}
		return name, nil
	default:
		return "", fmt.Errorf("%w: test fixture has no such path", ErrManagedPathForbidden)
	}
}

func (r testRoot) ResolveNoSymlink(relative string, mustExist bool) (string, error) {
	return r.Resolve(relative, mustExist)
}

func testManagedRoot(t *testing.T) ManagedRoot {
	t.Helper()
	return testRoot(t.TempDir())
}
