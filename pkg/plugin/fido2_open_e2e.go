//go:build e2e

package plugin

import (
	"strings"

	"github.com/olastor/age-plugin-fido2-hmac/internal/usbiphid"
	"github.com/olastor/go-libfido2"
)

const usbipScheme = "usbip://"

func openDevicePath(path string) (*libfido2.Device, error) {
	addr, ok := strings.CutPrefix(path, usbipScheme)
	if !ok {
		return libfido2.NewDevice(path)
	}
	return libfido2.NewDeviceWithTransport(path, func() (libfido2.Transport, error) {
		return usbiphid.Open(addr)
	})
}
