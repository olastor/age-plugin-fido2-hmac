package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olastor/age-plugin-fido2-hmac/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type secretTrackingDevice struct {
	plugin.MockFido2Device
	secretSize int
	secrets    [][]byte
	liveAtCall []bool
}

func (d *secretTrackingDevice) GetHmacSecret(credId []byte, salt []byte, pin string) ([]byte, error) {
	d.liveAtCall = append(d.liveAtCall, d.anyLive())
	secret := bytes.Repeat([]byte{0xa5}, d.secretSize)
	d.secrets = append(d.secrets, secret)
	return secret, nil
}

func (d *secretTrackingDevice) anyLive() bool {
	for _, s := range d.secrets {
		if !bytes.Equal(s, make([]byte, len(s))) {
			return true
		}
	}
	return false
}

func writeIdentities(t *testing.T, n int) string {
	t.Helper()
	var lines []string
	for j := 0; j < n; j++ {
		id := &plugin.Fido2HmacIdentity{
			Version: 2,
			Salt:    bytes.Repeat([]byte{byte(j)}, 32),
			CredId:  bytes.Repeat([]byte{byte(j + 1)}, 50),
		}
		lines = append(lines, id.String())
	}
	path := filepath.Join(t.TempDir(), "identities.txt")
	require.NoError(t, os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600))
	return path
}

func useDevice(t *testing.T, device plugin.Fido2Device) {
	t.Helper()
	orig := findDevice
	t.Cleanup(func() { findDevice = orig })
	findDevice = func(time.Duration, func(string) error) (plugin.Fido2Device, error) {
		return device, nil
	}
}

func TestConvertIdentitiesToRecipients_ClearsEachSecret(t *testing.T) {
	for _, pq := range []bool{false, true} {
		device := &secretTrackingDevice{secretSize: 32}
		useDevice(t, device)

		require.NoError(t, ConvertIdentitiesToRecipients(writeIdentities(t, 2), pq))

		assert.Equal(t, []bool{false, false}, device.liveAtCall, "pq=%v: an earlier secret was still in memory while the token was asked again", pq)
		assert.False(t, device.anyLive(), "pq=%v: a secret is still in memory after return", pq)
	}
}

func TestConvertIdentitiesToRecipients_ClearsSecretOnRecipientError(t *testing.T) {
	device := &secretTrackingDevice{secretSize: 16}
	useDevice(t, device)

	require.Error(t, ConvertIdentitiesToRecipients(writeIdentities(t, 1), true))

	assert.Len(t, device.secrets, 1)
	assert.False(t, device.anyLive(), "the secret is still in memory after a failed recipient derivation")
}
