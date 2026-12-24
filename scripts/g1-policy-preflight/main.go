// Command g1-policy-preflight validates the proposed policy for a layered hosted pilot.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/barisakdas/aip/internal/g1"
)

func run(args []string) int {
	flags := flag.NewFlagSet("g1-policy-preflight", flag.ContinueOnError)
	var proposed g1.PolicyFilePin
	var parents []g1.PolicyFilePin
	path := flags.String("policy-path", "", "repository-relative policy path from trusted configuration")
	flags.StringVar(&proposed.File, "candidate", "", "local file exported from the reviewed commit")
	flags.StringVar(&proposed.SHA256, "candidate-sha256", "", "SHA-256 of the proposed policy blob")
	flags.Func("parent", "trusted SHA256=FILE pin (repeat in policy layer order)", func(value string) error {
		digest, file, ok := strings.Cut(value, "=")
		if !ok || digest == "" || file == "" {
			return errors.New("expected SHA256=FILE")
		}
		parents = append(parents, g1.PolicyFilePin{File: file, SHA256: digest})
		return nil
	})
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || *path == "" || proposed.File == "" || proposed.SHA256 == "" {
		flags.Usage()
		return 2
	}
	report, err := g1.CheckProposedPolicy(*path, proposed, parents, g1.OSFS{})
	if err != nil {
		fmt.Fprintln(os.Stderr, "policy preflight could not complete")
		return 1
	}
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		return 1
	}
	if report.Result != "valid" {
		return 4
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
