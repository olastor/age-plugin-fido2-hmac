module github.com/olastor/age-plugin-fido2-hmac

go 1.26.0

require filippo.io/age v1.4.0

require (
	github.com/olastor/go-libfido2 v0.0.0-20250611191617-da5602ad9fbe
	github.com/rogpeppe/go-internal v1.16.0
	github.com/stretchr/testify v1.12.1
	golang.org/x/crypto v0.62.0
	golang.org/x/sys v0.51.0
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/term v0.49.0 // indirect
	golang.org/x/tools v0.49.0 // indirect
)

replace github.com/olastor/go-libfido2 => github.com/olastor-agent/go-libfido2 v0.0.0-20261228131422-641555dbce22
