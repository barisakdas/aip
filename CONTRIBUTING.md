# Contributing

AIP is a draft and is maintained by its owner. Outside contributions are welcome as issues and pull requests, with no promise that a pull request will be merged.

## License of contributions

The project is licensed under the [Apache License 2.0](LICENSE). By submitting a contribution you agree that it is licensed under the same terms (section 5 of the License), and you confirm that you have the right to submit it: it is your own work, or your employer or the original author allows you to contribute it under this license.

There is no contributor license agreement.

## What must not be contributed

- Secrets, private keys, tokens or credentials.
- Conversation transcripts, private review archives or personal data.
- Third-party material you cannot license under Apache-2.0.
- New dependencies. The module vendors a fixed allowlist; a dependency change needs an owner decision first.

## How to change something

1. Read the [README](README.md) for the layout and the status of each part. Accepted decisions (`docs/adrs/`, `.ai/decisions/`) are not changed by a pull request; propose a new decision instead.
2. Keep a change to one purpose. Use a conventional commit subject (`feat(scope): …`, `fix(scope): …`, `docs(scope): …`).
3. Run the checks from the repository root:

   ```sh
   GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOSUMDB=off GOFLAGS= CGO_ENABLED=0 go test -mod=vendor ./...
   go vet -mod=vendor ./...
   gofmt -l internal cmd
   ```

   `gofmt` must print nothing.
4. State in the pull request what you ran and what you did not run. A check that was not run is reported as not run.

## Security problems

Do not open a public issue. See [SECURITY.md](SECURITY.md).
