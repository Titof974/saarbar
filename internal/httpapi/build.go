package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"net/http"
	"os"
	"sort"
)

func (s *Server) handleBuild(w http.ResponseWriter, r *http.Request) {
	b, err := s.Build()
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"build": b})
}

// ExecutableBuild returns the first characters of the SHA-256 of the running executable.
// The embedded web assets are part of it.
func ExecutableBuild() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil))[:12], nil
}

// WatchedBuild returns the build identity of the executable and of the files of the
// directory, read again on each call.
func WatchedBuild(executable string, dir fs.FS) func() (string, error) {
	return func() (string, error) {
		h := sha256.New()
		io.WriteString(h, executable)
		var paths []string
		err := fs.WalkDir(dir, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				paths = append(paths, path)
			}
			return nil
		})
		if err != nil {
			return "", err
		}
		sort.Strings(paths)
		for _, path := range paths {
			body, err := fs.ReadFile(dir, path)
			if err != nil {
				return "", err
			}
			io.WriteString(h, path+"\x00")
			h.Write(body)
		}
		return hex.EncodeToString(h.Sum(nil))[:12], nil
	}
}
