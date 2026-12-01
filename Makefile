# Reproducible build: one commit gives one binary, bit for bit, whatever the
# machine it is built on (OS, CPU, Go settings, build path, git state).

BINARY := fb_recover_keys

# The released binary is for 64-bit x86 Linux and is cross-compiled from any
# host. For another platform: make TARGET_OS=darwin TARGET_ARCH=arm64
TARGET_OS   := linux
TARGET_ARCH := amd64

# The Go version comes from go.mod. If another one is installed, Go downloads
# this one and checks it against the Go checksum database.
export GOTOOLCHAIN := go$(shell sed -n 's/^go //p' go.mod)
export GOSUMDB := sum.golang.org
export CGO_ENABLED := 0
export GOFLAGS := -mod=readonly
export GOFIPS140 := off
# Ignore `go env -w` settings and any go.work in a parent directory.
export GOENV := off
export GOWORK := off
unexport GOEXPERIMENT

build: export GOOS := $(TARGET_OS)
build: export GOARCH := $(TARGET_ARCH)
build: export GOAMD64 := v1
build:
	go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o $(BINARY) .
	@sha256sum $(BINARY) 2>/dev/null || shasum -a 256 $(BINARY)

test:
	go test ./...

# Formatting, static checks and tests, as run by CI.
check:
	@unformatted=$$("$$(go env GOROOT)/bin/gofmt" -l .); \
		test -z "$$unformatted" || { echo "gofmt needed: $$unformatted"; exit 1; }
	go vet ./...
	go test ./...

# Check that the module cache was not changed after the modules were
# downloaded. The download itself is checked against go.sum by every build.
verify:
	go mod verify

clean:
	rm -f $(BINARY)

.PHONY: build test check verify clean
