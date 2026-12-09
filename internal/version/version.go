// Package version holds miniid's version.
package version

import (
	"fmt"
	"runtime"
)

// Version is the release version, without a leading "v". The release
// workflow refuses to publish a tag that does not match it, so bump it
// before tagging.
const Version = "0.0.1"

// String describes the build: version, Go version and platform.
func String() string {
	return fmt.Sprintf("miniid %s (%s, %s/%s)", Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
