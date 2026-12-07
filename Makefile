# Latchkey developer tasks
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w \
	-X github.com/sachin-acharya-projects/latchkey/internal/version.Version=$(VERSION) \
	-X github.com/sachin-acharya-projects/latchkey/internal/version.Commit=$(COMMIT) \
	-X github.com/sachin-acharya-projects/latchkey/internal/version.Date=$(DATE)

.PHONY: build test cover bench lint vet vuln fmt tidy clean images console e2e push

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

images:           ## container images: latchkey:dev and latchkey-console:dev
	docker build -t latchkey:dev .
	docker build -t latchkey-console:dev console

console:          ## type-check and build the admin console
	cd console && pnpm install --frozen-lockfile && pnpm run check && pnpm run build

e2e: images       ## real-browser end-to-end test (needs Google Chrome)
	test -f deploy/test-stack/master_key || head -c 32 /dev/urandom | base64 > deploy/test-stack/master_key
	docker compose -f deploy/test-stack/compose.yml down -v
	docker compose -f deploy/test-stack/compose.yml up -d
	sleep 5
	cd e2e && pnpm install --frozen-lockfile && pnpm test; status=$$?; cd .. && docker compose -f deploy/test-stack/compose.yml down -v; exit $$status

TAG ?= 0.1.0
push:             ## build and push both images: make push REGISTRY=registry.example.com [TAG=0.1.0]
	@test -n "$(REGISTRY)" || (echo "set REGISTRY, e.g. make push REGISTRY=registry.example.com"; exit 1)
	docker build -t $(REGISTRY)/latchkey:$(TAG) --build-arg VERSION=$(TAG) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) .
	docker build -t $(REGISTRY)/latchkey-console:$(TAG) console
	docker push $(REGISTRY)/latchkey:$(TAG)
	docker push $(REGISTRY)/latchkey-console:$(TAG)
