package embedfs

import (
	"embed"
	"io/fs"
)

//go:embed all:website
var websiteFS embed.FS

// WebsiteFS returns the embedded website filesystem rooted at "website/".
func WebsiteFS() (fs.FS, error) {
	return fs.Sub(websiteFS, "website")
}
