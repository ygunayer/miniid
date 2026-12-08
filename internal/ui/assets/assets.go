// Package assets embeds the generated stylesheet, a build output (run
// `go generate ./...` before building), and the pages' scripts.
package assets

// Generate the templ code for internal/ui, then the stylesheet. Keep this
// order: Tailwind reads class names from the generated code.
//go:generate go tool templ generate -path ..
//go:generate go run ../../../tools/tailwind -i css/input.css -o css/output.css --minify

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
)

//go:embed css/output.css js/*.js
var FS embed.FS

// CSSPath and AdminJSPath are the asset URLs, versioned by content so
// browsers can cache them for long.
var (
	CSSPath     = versioned("css/output.css")
	AdminJSPath = versioned("js/admin.js")
)

func versioned(name string) string {
	b, err := FS.ReadFile(name)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(b)
	return "/assets/" + name + "?v=" + hex.EncodeToString(h[:6])
}
