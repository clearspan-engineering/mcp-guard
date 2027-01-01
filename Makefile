BINARY := mcp-guard
BIN_DIR := bin
PREFIX ?= /usr/local
VERSION ?= 0.2.0

.PHONY: build test vet demo clean install

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o $(BIN_DIR)/$(BINARY) ./cmd/mcp-guard

test:
	go test -v -race -cover ./...

vet:
	go vet ./...

demo: build
	./$(BIN_DIR)/$(BINARY) --demo

install: build
	install -m 0755 $(BIN_DIR)/$(BINARY) $(PREFIX)/bin/$(BINARY)

clean:
	rm -rf $(BIN_DIR)
