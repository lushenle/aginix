//go:build embed_web

package server

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var rawDistFS embed.FS

func embeddedWebFS() fs.FS {
	sub, err := fs.Sub(rawDistFS, "dist")
	if err != nil {
		panic("invalid embedded dist directory: " + err.Error())
	}
	return sub
}
