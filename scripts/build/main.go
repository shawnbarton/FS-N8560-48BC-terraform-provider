// Command build compiles the provider for the current OS and prints the
// Terraform CLI configuration (dev_overrides) that points at it.
//
// It is written in Go so that the same command works on Windows and Linux:
//
//	go run ./scripts/build                # to ./bin
//	go run ./scripts/build -o C:\tf\providers
//	go run ./scripts/build -version 1.0.0
//
// It runs `go build -o <dir>/terraform-provider-fsnetconf[.exe] .` with
// -ldflags "-X main.version=<version>", then runs the binary with
// -build-info to show what it made.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func main() {
	out := flag.String("o", "bin", "output directory for the provider binary")
	version := flag.String("version", "dev", "version string embedded in the binary")
	flag.Parse()

	dir, err := filepath.Abs(*out)
	if err != nil {
		fail("output directory: %v", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fail("create %s: %v", dir, err)
	}

	name := "terraform-provider-fsnetconf"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin := filepath.Join(dir, name)

	cmd := exec.Command("go", "build", "-o", bin, "-ldflags", "-X main.version="+*version, ".")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	fmt.Printf("building %s (%s/%s)\n", bin, runtime.GOOS, runtime.GOARCH)
	if err := cmd.Run(); err != nil {
		fail("go build: %v", err)
	}
	info, err := exec.Command(bin, "-build-info").Output()
	if err != nil {
		fail("%s -build-info: %v", bin, err)
	}
	fmt.Print(string(info))

	cliConfig := "~/.terraformrc"
	if runtime.GOOS == "windows" {
		cliConfig = `%APPDATA%\terraform.rc`
	}
	// HCL strings use backslash escapes, so write Windows paths with forward
	// slashes, which Terraform accepts.
	hclDir := strings.ReplaceAll(dir, `\`, `/`)
	fmt.Printf(`
built: %s

Terraform CLI configuration (%s, or a file named by TF_CLI_CONFIG_FILE):

provider_installation {
  dev_overrides {
    "local/fsnetconf" = "%s"
  }
  direct {}
}

With dev_overrides you do NOT need "terraform init" for this provider; see README.md.
The provider block must say build = "production" (see examples/switch).
`, bin, cliConfig, hclDir)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "build: "+format+"\n", args...)
	os.Exit(1)
}
