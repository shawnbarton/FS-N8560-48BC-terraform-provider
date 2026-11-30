// Command terraform-provider-fsnetconf is a Terraform provider for an FS
// N8560 switch, managed over NETCONF (see README.md).
// `terraform-provider-fsnetconf -build-info` prints its version and build.
//
// Terraform starts this binary itself as a plugin; you do not run it by hand.
// tf6server.Serve starts a gRPC "provider server" that Terraform talks to
// using the plugin protocol (version 6).
package main

import (
	"flag"
	"fmt"
	"log"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6/tf6server"

	"github.com/shawnbarton/fs-n8560-48bc-terraform-provider/internal/provider"
)

// version is "dev" for local builds. scripts/build can set it with
// -ldflags "-X main.version=…".
var version = "dev"

func main() {
	var debug, buildInfo bool
	flag.BoolVar(&debug, "debug", false, "run the provider with support for debuggers like delve")
	flag.BoolVar(&buildInfo, "build-info", false, "print the version and the build, and exit")
	flag.Parse()
	if buildInfo {
		fmt.Printf("terraform-provider-fsnetconf %s, %s build\n", version, provider.BuildName())
		return
	}

	var opts []tf6server.ServeOpt
	if debug {
		opts = append(opts, tf6server.WithManagedDebug())
	}
	// The provider address: hostname/namespace/type. "local/fsnetconf" is
	// not published anywhere; Terraform finds the binary through
	// dev_overrides in the CLI configuration (see README.md).
	if err := tf6server.Serve("registry.terraform.io/local/fsnetconf", provider.NewServer(version), opts...); err != nil {
		log.Fatal(err.Error())
	}
}
