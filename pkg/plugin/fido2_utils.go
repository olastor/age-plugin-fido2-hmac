package plugin

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/olastor/go-libfido2"
)

func listEligibleDevices() ([]*libfido2.Device, error) {
	locs, err := libfido2.DeviceLocations()
	if err != nil {
		return nil, err
	}

	devs := []*libfido2.Device{}
	for _, loc := range locs {
		dev, _ := libfido2.NewDevice(loc.Path)

		isFido, err := dev.IsFIDO2()
		if err != nil || !isFido {
			continue
		}

		info, err := dev.Info()
		if err != nil {
			continue
		}

		if !slices.Contains(info.Extensions, string(libfido2.HMACSecretExtension)) {
			continue
		}

		devs = append(devs, dev)
	}

	return devs, nil
}

func FindDevice(
	timeout time.Duration,
	displayMessage func(message string) error,
) (Fido2Device, error) {
	devicePathFromEnv := os.Getenv("FIDO2_TOKEN")
	if devicePathFromEnv != "" {
		err := displayMessage(fmt.Sprintf("Using device path from env: %s", devicePathFromEnv))
		if err != nil {
			return nil, err
		}
		dev, err := libfido2.NewDevice(devicePathFromEnv)
		if err != nil {
			return nil, err
		}
		return NewLibFido2Device(dev), nil
	}

	start := time.Now()

	for time.Since(start) < timeout {

		devs, err := listEligibleDevices()
		if err != nil {
			return nil, err
		}

		if len(devs) == 1 {
			return NewLibFido2Device(devs[0]), nil
		} else if len(devs) > 1 {
			msg := fmt.Sprintf("Found %d devices. Please touch the one you want to use.", len(devs))
			err := displayMessage(msg)
			if err != nil {
				return nil, err
			}
			selected, err := libfido2.SelectDevice(devs, 10*time.Second)
			if err != nil {
				return nil, err
			}
			return NewLibFido2Device(selected), nil
		}

		time.Sleep(200 * time.Millisecond)
	}

	return nil, errors.New("timed out waiting for device")
}

func hasPinSet(device *libfido2.Device) (bool, error) {
	info, err := device.Info()
	if err != nil {
		return false, err
	}

	for _, option := range info.Options {
		if option.Name != "clientPin" {
			continue
		}

		return option.Value == "true", nil
	}

	return false, nil
}

func generateNewCredential(
	device *libfido2.Device,
	pin string,
	algorithm libfido2.CredentialType,
) (credId []byte, error error) {
	cdh := libfido2.RandBytes(32)
	userId := libfido2.RandBytes(32)
	userName := b64.EncodeToString(libfido2.RandBytes(6))

	attest, err := device.MakeCredential(
		cdh,
		libfido2.RelyingParty{
			ID: RELYING_PARTY,
		},
		libfido2.User{
			ID:   userId,
			Name: userName,
		},
		algorithm,
		pin,
		&libfido2.MakeCredentialOpts{
			Extensions: []libfido2.Extension{libfido2.HMACSecretExtension},
			RK:         "false",
		},
	)

	if err != nil {
		return nil, err
	}

	return attest.CredentialID, nil
}

func hasCredential(device *libfido2.Device, credId []byte) bool {
	_, err := device.Assertion(
		RELYING_PARTY,
		libfido2.RandBytes(32),
		[][]byte{credId},
		"",
		&libfido2.AssertionOpts{UP: libfido2.False},
	)
	return !errors.Is(err, libfido2.ErrNoCredentials)
}

func getHmacSecret(device *libfido2.Device, credId []byte, salt []byte, pin string) ([]byte, error) {
	if len(salt) != 32 {
		return nil, errors.New("salt must be 32 bytes")
	}

	cdh := libfido2.RandBytes(32)

	assertion, err := device.Assertion(
		RELYING_PARTY,
		cdh,
		[][]byte{credId},
		pin,
		&libfido2.AssertionOpts{
			Extensions: []libfido2.Extension{libfido2.HMACSecretExtension},
			HMACSalt:   salt,
		},
	)

	if err != nil {
		return nil, err
	}

	if assertion.HMACSecret == nil || len(assertion.HMACSecret) != 32 {
		return nil, errors.New("invalid hmac secret")
	}

	return assertion.HMACSecret, nil
}
