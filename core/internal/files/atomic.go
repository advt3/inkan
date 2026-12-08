package files

import (
	"fmt"
	"os"
	"path/filepath"
)

// WriteSpec describes a single file to write atomically.
type WriteSpec struct {
	Path string
	Data []byte
	Mode os.FileMode
}

// WriteAll stages every file as a temporary file in its target directory with
// the target mode set before writing bytes, syncs each, and renames them all
// only after every staged write succeeds.
func WriteAll(specs []WriteSpec) error {
	type staged struct {
		tmp  string
		dest string
	}
	var created []staged
	cleanup := func() {
		for _, s := range created {
			_ = os.Remove(s.tmp)
		}
	}

	for _, spec := range specs {
		dir := filepath.Dir(spec.Path)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			cleanup()
			return fmt.Errorf("create dir %s: %w", dir, err)
		}
		f, err := os.CreateTemp(dir, ".inkan-tmp-*")
		if err != nil {
			cleanup()
			return fmt.Errorf("create temp for %s: %w", spec.Path, err)
		}
		tmpName := f.Name()
		created = append(created, staged{tmp: tmpName, dest: spec.Path})

		if err := f.Chmod(spec.Mode); err != nil {
			_ = f.Close()
			cleanup()
			return fmt.Errorf("chmod temp for %s: %w", spec.Path, err)
		}
		if _, err := f.Write(spec.Data); err != nil {
			_ = f.Close()
			cleanup()
			return fmt.Errorf("write temp for %s: %w", spec.Path, err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			cleanup()
			return fmt.Errorf("sync temp for %s: %w", spec.Path, err)
		}
		if err := f.Close(); err != nil {
			cleanup()
			return fmt.Errorf("close temp for %s: %w", spec.Path, err)
		}
	}

	for _, s := range created {
		if err := os.Rename(s.tmp, s.dest); err != nil {
			cleanup()
			return fmt.Errorf("rename %s to %s: %w", s.tmp, s.dest, err)
		}
	}
	return nil
}

// WriteFile atomically writes a single file with the given mode.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	return WriteAll([]WriteSpec{{Path: path, Data: data, Mode: mode}})
}
