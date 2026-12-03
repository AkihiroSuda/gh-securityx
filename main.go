// Command gh-securityx is a GitHub CLI extension that mirrors repository
// security advisories into a local directory.
package main

import (
	"os"

	"github.com/AkihiroSuda/gh-securityx/cmd"
)

func main() {
	os.Exit(cmd.Execute())
}
