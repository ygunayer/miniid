// Command tailwind runs the pinned Tailwind CSS standalone CLI. On first use
// it downloads the build for this machine into bin/ at the module root (so
// it works from `go generate` in any package) and checks it against the
// release's published SHA-256; later runs reuse the verified copy. Arguments
// are passed to Tailwind; with none, it only downloads.
//
//	go run ./tools/tailwind -i input.css -o output.css --minify
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

const version = "v4.3.5"

// From https://github.com/tailwindlabs/tailwindcss/releases/download/v4.3.5/sha256sums.txt
var sums = map[string]string{
	"tailwindcss-linux-arm64":      "ffcd0d21dbd7c605dc12743ff0c0b47debc963c86b399674084c1c8f2c96ecad",
	"tailwindcss-linux-arm64-musl": "564dad3028c029b0c69042c66a7a79873ed7289b73fcb7b37973fbf79cb9a32f",
	"tailwindcss-linux-x64":        "e47695cee3f0d90623a91f3939b08bdee610eb5ad99340adff9d4145b284d6cc",
	"tailwindcss-linux-x64-musl":   "bb050edd13f15006d872a9bb1772b908618a8df6806d30bf095cba26a09e640b",
	"tailwindcss-macos-arm64":      "f3f4f5d1727e2b693b8f1c9a1492b5dd87008c86ea286bee1589cb458e6235fc",
	"tailwindcss-macos-x64":        "a63702686a3ed048b3135d84a73be49ea9d47f880c9b20e54b3ef60934ad8cdf",
	"tailwindcss-windows-x64.exe":  "2803583268c53f4713e89943e211081fddb186c0a4a7d07b5c342c6ae853ec95",
}

func main() {
	root, err := moduleRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "tailwind:", err)
		os.Exit(1)
	}
	bin, err := install(filepath.Join(root, "bin"), isMusl())
	if err != nil {
		fmt.Fprintln(os.Stderr, "tailwind:", err)
		os.Exit(1)
	}
	if len(os.Args) < 2 {
		return
	}
	cmd := exec.Command(bin, os.Args[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "tailwind:", err)
		os.Exit(1)
	}
}

// isMusl reports a musl-based Linux (e.g. Alpine), which needs the musl build.
func isMusl() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	m, _ := filepath.Glob("/lib/ld-musl-*")
	return len(m) > 0
}

func assetName(musl bool) (string, error) {
	osName := map[string]string{"linux": "linux", "darwin": "macos", "windows": "windows"}[runtime.GOOS]
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	name := "tailwindcss-" + osName + "-" + arch
	if musl && runtime.GOOS == "linux" {
		name += "-musl"
	}
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if _, ok := sums[name]; !ok || osName == "" || arch == "" {
		return "", fmt.Errorf("no Tailwind %s build for %s/%s", version, runtime.GOOS, runtime.GOARCH)
	}
	return name, nil
}

// install makes sure a verified binary is in dir and returns its path.
func install(dir string, musl bool) (string, error) {
	name, err := assetName(musl)
	if err != nil {
		return "", err
	}
	want := sums[name]
	dst := filepath.Join(dir, "tailwindcss")
	if runtime.GOOS == "windows" {
		dst += ".exe"
	}
	if got, err := fileSum(dst); err == nil && got == want {
		return dst, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	url := "https://github.com/tailwindlabs/tailwindcss/releases/download/" + version + "/" + name
	fmt.Fprintln(os.Stderr, "downloading", url)
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, resp.Status)
	}
	tmp, err := os.CreateTemp(dir, ".tailwindcss-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, 512<<20)); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return "", fmt.Errorf("%s: SHA-256 %s, want %s", name, got, want)
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return "", err
	}
	os.Remove(dst)
	return dst, os.Rename(tmp.Name(), dst)
}

func fileSum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// moduleRoot is the nearest directory at or above the working directory
// that holds go.mod.
func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("no go.mod found above the working directory")
		}
		dir = parent
	}
}
