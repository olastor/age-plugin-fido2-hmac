//go:build !e2e

package plugin

import "github.com/olastor/go-libfido2"

func openDevicePath(path string) (*libfido2.Device, error) {
	return libfido2.NewDevice(path)
}
