build:
	go build -ldflags "-X main.Version=$$(git describe --tags --always)" ./cmd/...

test: build
	go test -v ./...

test-e2e: build
	testscript ./cmd/age-plugin-fido2-hmac/testdata/*.txtar

test-e2e-usbip:
	go build -tags e2e -ldflags "-X main.Version=$$(git describe --tags --always)" ./cmd/...
	PATH="$(CURDIR):$$PATH" FIDO2_TOKEN="$${FIDO2_TOKEN:-usbip://127.0.0.1:3240}" testscript -e FIDO2_TOKEN ./cmd/age-plugin-fido2-hmac/testdata/*.txtar

format:
	go fmt ./pkg/... ./cmd/...

lint:
	golangci-lint run

lint-fix:
	golangci-lint run --fix

clean:
	rm -f age-plugin-fido2-hmac
