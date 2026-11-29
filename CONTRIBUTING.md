# Contributing to Vraxter Hub

Thank you for contributing to `github.com/vraxter/hub`. All code and catalog contributions are licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).

## Mandatory Engineering Guardrails

Every pull request is verified by [.github/workflows/ci.yml](.github/workflows/ci.yml):

1. **Zero-CGO (`CGO_ENABLED=0`)**: All Go builds, cross-compiles, and tests must pass with `CGO_ENABLED=0`.
2. **Zero External Dependencies in Go Modules**: Both `client/go.mod` and `cmd/vxhub/go.mod` must use strictly the Go standard library (plus `cmd/vxhub` referencing sibling `github.com/vraxter/hub/client`) so `client` embeds cleanly into `vraxter` without adding transitive dependencies.
3. **File Length Ceiling (`<= 350` lines)**: Every production `.go` file (excluding `*_test.go`) must be **at most 350 lines**.
4. **Test Coverage (`>= 85 %`)**: Both `client/` and `cmd/vxhub/` must maintain at least **85 % statement coverage**, including adversarial negative cases (tampered signatures, rollback, downgrade, path traversal, redirect downgrades).
5. **Zero Private Keys in Git**: Never commit `*.key` or `*.pem` files.

## Publishing & Auditing a Skill in the Hub

1. **Author & Compile**: Build your skill with `github.com/vraxter/sdks/go` (`GOOS=wasip1 GOARCH=wasm CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"`).
2. **Pack & Sign**: Package and Ed25519-sign your skill using `vxpkg pack` (`github.com/vraxter/sdks/cmd/vxpkg`).
3. **Register Public Author Key**: Submit your 64-char hex Ed25519 public key under `registry/keys/authors/<author>.pub` (never the private key).
4. **Add Bundle & Metadata**: Place `<name>-<version>.vxpkg` under `registry/packages/<name>/<version>/` and an optional `registry/packages/<name>/meta.json` declaring `mode` (`read-only` or `mutating`), `category`, and `tags`.
5. **Security Review & Hub Signing**: Maintainers audit the skill manifest permissions (`network_mode`, `allowed_ports`, `max_fuel`, `max_memory_pages`, `secret_headers`), rebuild `registry/index.json` with a monotonically incremented `--sequence`, sign `registry/index.json.sig` offline with the Hub root key, and confirm `vxhub verify --registry ./registry --pubkey ./registry/keys/hub-root.pub` passes.
