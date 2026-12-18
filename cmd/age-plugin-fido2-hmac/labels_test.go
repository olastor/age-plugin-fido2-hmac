package main

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"filippo.io/age"
	page "filippo.io/age/plugin"
	"github.com/olastor/age-plugin-fido2-hmac/internal/bech32"
	"github.com/olastor/age-plugin-fido2-hmac/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildPlugin(t *testing.T) {
	dir := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(dir, "age-plugin-fido2-hmac"), ".")
	build.Stderr = os.Stderr
	require.NoError(t, build.Run())
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func fido2Recipient(t *testing.T, version uint16, native string) string {
	_, pubKey, err := bech32.Decode(native)
	require.NoError(t, err)
	r := &plugin.Fido2HmacRecipient{
		Version:      version,
		NativePubKey: pubKey,
		RequirePin:   true,
		Salt:         make([]byte, 32),
		CredId:       make([]byte, 50),
	}
	return r.String()
}

func TestPluginProtocolLabels(t *testing.T) {
	buildPlugin(t)
	ui := &page.ClientUI{
		DisplayMessage: func(name, message string) error { return nil },
		WaitTimer:      func(name string) {},
	}

	hybrid, err := age.GenerateHybridIdentity()
	require.NoError(t, err)
	classic, err := age.GenerateX25519Identity()
	require.NoError(t, err)

	pq, err := page.NewRecipient(fido2Recipient(t, 3, hybrid.Recipient().String()), ui)
	require.NoError(t, err)
	_, labels, err := pq.WrapWithLabels(make([]byte, 16))
	require.NoError(t, err)
	assert.Equal(t, []string{"postquantum"}, labels)

	v2, err := page.NewRecipient(fido2Recipient(t, 2, classic.Recipient().String()), ui)
	require.NoError(t, err)
	_, labels, err = v2.WrapWithLabels(make([]byte, 16))
	require.NoError(t, err)
	assert.Empty(t, labels)

	_, err = age.Encrypt(io.Discard, pq, hybrid.Recipient())
	require.NoError(t, err, "pq fido2 recipients mix with native pq recipients")

	_, err = age.Encrypt(io.Discard, pq, classic.Recipient())
	require.Error(t, err, "pq fido2 recipients must not mix with classic ones")
}
