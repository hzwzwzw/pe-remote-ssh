GO ?= go
DIST_DIR := dist

.PHONY: all clean test build-server-linux build-server-linux-arm64 build-server-windows build-agent-windows build-agent-linux

all: build-server-linux build-server-linux-arm64 build-server-windows build-agent-windows build-agent-linux

build-server-linux:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/pe-server-linux-amd64 ./cmd/pe-server

build-server-linux-arm64:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/pe-server-linux-arm64 ./cmd/pe-server

build-server-windows:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/pe-server-windows-amd64.exe ./cmd/pe-server

build-agent-windows:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/pe-agent-windows-amd64.exe ./cmd/pe-agent

build-agent-linux:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/pe-agent-linux-amd64 ./cmd/pe-agent

test:
	$(GO) test -v -race ./...

clean:
	rm -rf $(DIST_DIR)
