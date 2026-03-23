VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || date +%Y%m%d)
BINARY  := netwatch
LDFLAGS := -ldflags "-s -w -X main.version=$(VERSION)"

.PHONY: build static install clean test bench

build:
	go build $(LDFLAGS) -o $(BINARY) .

static:
	CGO_ENABLED=0 GOOS=linux go build $(LDFLAGS) -o $(BINARY) .

install: static
	install -m 755 $(BINARY) /usr/local/bin/$(BINARY)
	install -d /etc/netwatch
	install -m 644 config.example.yaml /etc/netwatch/config.yaml || true
	id -u netwatch &>/dev/null || useradd -r -s /sbin/nologin -d /nonexistent netwatch

clean:
	rm -f $(BINARY)

test:
	go test ./...

bench:
	go test -bench=. -benchmem ./...
