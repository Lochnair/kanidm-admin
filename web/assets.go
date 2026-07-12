package web

import "embed"

// Static contains the pinned, locally vendored browser assets.
//
//go:embed static
var Static embed.FS
