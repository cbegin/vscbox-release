// Package web is the console's page, embedded in the binary, so the binary is
// the whole install: nothing is read from disk at runtime.
package web

import "embed"

// FS holds the page and its vendored libraries.
//
//go:embed index.html app.css icon.svg js vendor
var FS embed.FS
