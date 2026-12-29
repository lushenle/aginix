//go:build !embed_web

package server

import (
	"io/fs"
	"testing/fstest"
)

func embeddedWebFS() fs.FS {
	return fstest.MapFS{
		"index.html": &fstest.MapFile{
			Data: []byte("<!doctype html><html><body>Aginix Web Console (dev placeholder)</body></html>"),
		},
	}
}
