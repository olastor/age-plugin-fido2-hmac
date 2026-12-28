build:
	go build -ldflags "-X main.Version=$$(git describe --tags --always)" ./cmd/...

test: build
	go test -v ./...

test-e2e:
	go test -tags e2e -count=1 -v ./cmd/age-plugin-fido2-hmac

test-e2e-usbip:
	FIDO2_TOKEN="$${FIDO2_TOKEN:-usbip://127.0.0.1:3240}" go test -tags e2e -count=1 -v ./cmd/age-plugin-fido2-hmac

format:
	go fmt ./pkg/... ./cmd/...

lint:
	golangci-lint run

lint-fix:
	golangci-lint run --fix

clean:
	rm -f age-plugin-fido2-hmac
