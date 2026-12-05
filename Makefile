# Latchkey developer tasks
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X github.com/sachin-acharya-projects/latchkey/internal/version.Version=$(VERSION) \
	-X github.com/sachin-acharya-projects/latchkey/internal/version.Commit=$(COMMIT) \
	-X github.com/sachin-acharya-projects/latchkey/internal/version.Date=$(DATE)

.PHONY: build test cover bench lint vet vuln fmt tidy clean

build:            ## build bin/latch
	CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/latch ./cmd/latch

test:             ## run all tests with the race detector
	go test -race ./...

cover:            ## coverage report
	go test -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

bench:            ## authz benchmarks (budget: < 50µs per decision)
	go test -run '^$$' -bench . -benchmem ./internal/authz/

vet:
	go vet ./...

lint:             ## golangci-lint (incl. layering rules in .golangci.yml)
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.6.2 run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

fmt:
	gofmt -s -w .

tidy:
	go mod tidy

clean:
	rm -rf bin coverage.out
