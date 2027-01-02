.PHONY: sqlc sqlc-check fmt check test test-rust test-gateway test-bff test-web build

sqlc:
	cd services/search-gateway && sqlc generate

sqlc-check: sqlc
	test -z "$$(git status --porcelain services/search-gateway/internal/store/db)"

fmt:
	cargo fmt --all
	cd services/search-gateway && gofmt -w .
	cd services/web-console/bff && gofmt -w .

check:
	git diff --check
	CARGO_NET_OFFLINE=true cargo fmt --all -- --check
	CARGO_NET_OFFLINE=true cargo clippy --all-targets --all-features -- -D warnings
	cd services/search-gateway && test -z "$$(gofmt -l .)" && go vet ./...
	cd services/web-console/bff && test -z "$$(gofmt -l .)" && go vet ./...
	cd services/web-console/web && npm run lint && npm run typecheck

test-rust:
	CARGO_NET_OFFLINE=true cargo test --all-targets
	CARGO_NET_OFFLINE=true cargo test --doc

test-gateway:
	cd services/search-gateway && go test -race ./...

test-bff:
	cd services/web-console/bff && go test -race ./...

test-web:
	cd services/web-console/web && npm test

test: test-rust test-gateway test-bff test-web

build:
	CARGO_NET_OFFLINE=true cargo build --release
	cd services/search-gateway && go build -o /tmp/search-gateway ./cmd/search-gateway
	cd services/web-console/bff && go build -o /tmp/web-console ./cmd/web-console
	cd services/web-console/web && npm run build
