MODULE   := github.com/user/proxy
VERSION  := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS  := -s -w -X main.version=$(VERSION)

# Output binaries
SERVER_BIN   := proxy-server
CLIENT_BIN   := proxy-client

.PHONY: all build server client tidy test clean fmt vet linux-server windows-client

all: tidy fmt vet test build

# ---------- Build ----------

build: server client

server:
	go build -ldflags "$(LDFLAGS)" -o $(SERVER_BIN) ./cmd/server/

client:
	go build -ldflags "$(LDFLAGS)" -o $(CLIENT_BIN) ./cmd/client/

# Cross-compile: Linux server + Windows client
linux-server:
	GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(SERVER_BIN) ./cmd/server/

windows-client:
	GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(CLIENT_BIN).exe ./cmd/client/

# ---------- Dev ----------

tidy:
	go mod tidy

fmt:
	go fmt ./...

vet:
	go vet ./...

test:
	go test -v -race ./internal/...

# ---------- Clean ----------

clean:
	rm -f $(SERVER_BIN) $(CLIENT_BIN) $(CLIENT_BIN).exe
