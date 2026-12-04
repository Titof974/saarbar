package vex

import (
	"fmt"
	"io"
	"io/fs"
	"os"
)

// maxDocument bounds a VEX document read from a checkout, as an upload is bounded.
const maxDocument = 64 << 20

// readDocumentFile reads a document of a checkout, which a branch's author wrote and the
// server reads with its own rights.  Only a regular file is read, and up to maxDocument:
// a link could point anywhere on the server's machine, /dev/zero among it, and a device or a
// pipe could hold the read forever.  The entry is the walk's, which does not follow links.
func readDocumentFile(path string, d fs.DirEntry) (body []byte, ok bool, err error) {
	if !d.Type().IsRegular() {
		return nil, false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	body, err = io.ReadAll(io.LimitReader(f, maxDocument+1))
	if err != nil {
		return nil, false, err
	}
	if len(body) > maxDocument {
		return nil, false, fmt.Errorf("larger than %d MiB", maxDocument>>20)
	}
	return body, true, nil
}
