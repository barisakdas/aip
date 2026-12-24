// Package e2e holds end-to-end scenario tests of the G1 governed change gate. They build realistic
// trusted and head checkouts from the shipped templates (templates/g1) in temporary directories and
// drive everything through the real CLI entry point (internal/cli.Run): `gate subject`, `approval
// sign` and `gate check`. Signing keys are derived at test time and written only beneath the test's
// temporary directory; no private key is stored in the repository.
//
// The package has no production code; this file exists so that the directory is a buildable package.
package e2e
