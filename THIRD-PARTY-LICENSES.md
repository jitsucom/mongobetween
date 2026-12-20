# Third-party licenses

This project is distributed under the Apache License, Version 2.0 (see `LICENSE`). Per Apache-2.0 §4(d), redistributions must preserve the upstream `NOTICE` text from Apache-licensed dependencies. See the separate `NOTICE` file at the repo root for those notices.

## Go runtime dependencies

The Linux amd64 build with CGO disabled links 12 third-party Go modules. This list groups modules by their top-level license files. It excludes the Go standard library, test tools and container OS packages.

| License family | Modules |
|---|---|
| MIT | `github.com/DataDog/datadog-go`, `github.com/youmark/pkcs8`, `go.uber.org/atomic`, `go.uber.org/multierr`, `go.uber.org/zap` |
| BSD | `github.com/klauspost/compress`, `golang.org/x/crypto`, `golang.org/x/sync`, `golang.org/x/text` |
| Apache-2.0 | `github.com/xdg-go/scram`, `github.com/xdg-go/stringprep`, `go.mongodb.org/mongo-driver/v2` |

To check the linked modules and their versions and generate a CycloneDX SBOM with Syft, run

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/mongobetween .
go version -m bin/mongobetween
syft file:bin/mongobetween -o cyclonedx-json=bin/sbom.cdx.json
```
