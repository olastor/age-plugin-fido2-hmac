//go:build e2e

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rogpeppe/go-internal/testscript"
)

func TestMain(m *testing.M) {
	testscript.Main(m, map[string]func(){
		"age-plugin-fido2-hmac": main,
	})
}

func TestScripts(t *testing.T) {
	// the scripts enter wrong PINs, which can lock a real token
	token := os.Getenv("FIDO2_TOKEN")
	if !strings.HasPrefix(token, "usbip://") {
		t.Fatalf("FIDO2_TOKEN must be a simulated device (usbip://host:port), got %q", token)
	}
	files, err := filepath.Glob("testdata/*.txtar")
	if err != nil {
		t.Fatal(err)
	}
	// one script at a time, they share the device
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			testscript.Run(t, testscript.Params{
				Files: []string{file},
				Setup: func(env *testscript.Env) error {
					env.Setenv("FIDO2_TOKEN", token)
					return nil
				},
			})
		})
	}
}
