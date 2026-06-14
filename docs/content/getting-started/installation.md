---
title: "Installation"
description: "Install shodan-idb from a release, with go install, or from source."
weight: 20
---

## Prebuilt binaries

Every [release](https://github.com/tamnd/shodan-idb-cli/releases) carries archives for Linux, macOS,
and Windows on amd64 and arm64, plus deb, rpm, and apk packages for Linux.
Download, unpack, put `shodan-idb` on your `PATH`, done. The `checksums.txt`
on each release is signed with keyless [cosign](https://docs.sigstore.dev/) if
you want to verify before running.

## With Go

```bash
go install github.com/tamnd/shodan-idb-cli/cmd/shodan-idb@latest
```

That puts `shodan-idb` in `$(go env GOPATH)/bin`, which is `~/go/bin` unless
you moved it. Make sure that directory is on your `PATH`.

## From source

```bash
git clone https://github.com/tamnd/shodan-idb-cli
cd shodan-idb-cli
make build        # produces ./bin/shodan-idb
./bin/shodan-idb version
```

## Container image

```bash
docker run --rm ghcr.io/tamnd/shodan-idb:latest --help
```

## Checking the install

```bash
shodan-idb version
```

prints the version and exits.
