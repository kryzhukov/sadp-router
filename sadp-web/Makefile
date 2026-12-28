VERSION ?= 0.5.3
GO ?= go
DIST ?= ../dist

.PHONY: all test build packages source clean

all: test build packages source

test:
	$(GO) test ./...
	$(GO) vet ./...

build:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags '-s -w -X main.version=$(VERSION)' -o $(DIST)/sadp-web-linux-arm64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat $(GO) build -trimpath -ldflags '-s -w -X main.version=$(VERSION)' -o $(DIST)/sadp-web-linux-mipsle .

packages: build
	python3 scripts/build_ipk.py --binary $(DIST)/sadp-web-linux-arm64 --arch aarch64-3.10 --version $(VERSION) --outdir $(DIST)
	python3 scripts/build_ipk.py --binary $(DIST)/sadp-web-linux-mipsle --arch mipsel-3.4 --version $(VERSION) --outdir $(DIST)
	python3 scripts/build_ipk.py --binary $(DIST)/sadp-web-linux-mipsle --arch mipselsf-3.4 --version $(VERSION) --outdir $(DIST)
	./scripts/make_tarball.sh $(VERSION) $(DIST)

source:
	tar -czf $(DIST)/sadp-web-$(VERSION)-src.tar.gz -C .. sadp-web LICENSE

clean:
	rm -rf $(DIST)
