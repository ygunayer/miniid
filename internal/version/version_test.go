package version

import (
	"regexp"
	"strings"
	"testing"
)

// Release tags are "v" + Version, and Docker tags are derived from it, so
// it must be plain semantic versioning.
func TestVersionIsSemver(t *testing.T) {
	if !regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$`).MatchString(Version) {
		t.Fatalf("Version %q is not MAJOR.MINOR.PATCH", Version)
	}
	if !strings.Contains(String(), Version) {
		t.Fatalf("String() = %q lacks the version", String())
	}
}
