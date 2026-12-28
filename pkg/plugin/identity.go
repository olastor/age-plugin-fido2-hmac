package plugin

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"filippo.io/age"
	"github.com/olastor/age-plugin-fido2-hmac/internal/bech32"
	"github.com/olastor/age-plugin-fido2-hmac/internal/mlock"
	"github.com/olastor/go-libfido2"
	"golang.org/x/crypto/chacha20poly1305"
)

func (i *Fido2HmacIdentity) X25519Identity() (*age.X25519Identity, error) {
	identityStr, _ := bech32.Encode("AGE-SECRET-KEY-", i.secretKey)
	return age.ParseX25519Identity(strings.ToUpper(identityStr))
}

func (i *Fido2HmacIdentity) HybridIdentity() (*age.HybridIdentity, error) {
	identityStr, _ := bech32.Encode("AGE-SECRET-KEY-PQ-", i.secretKey)
	return age.ParseHybridIdentity(strings.ToUpper(identityStr))
}

func (i *Fido2HmacIdentity) Recipient() (*Fido2HmacRecipient, error) {
	switch i.Version {
	case 1:
		return &Fido2HmacRecipient{
			Version:    1,
			RequirePin: i.RequirePin,
			CredId:     i.CredId,
			Device:     i.Device,
			Plugin:     i.Plugin,
			UI:         i.UI,
		}, nil
	case 2:
		var nativePubKey []byte
		var version uint16

		if i.PQ {
			version = 3
			hybridIdentity, err := i.HybridIdentity()
			if err != nil {
				return nil, err
			}

			_, nativePubKey, err = bech32.Decode(hybridIdentity.Recipient().String())
			if err != nil {
				return nil, err
			}
		} else {
			version = 2
			x25519Identity, err := i.X25519Identity()
			if err != nil {
				return nil, err
			}

			_, nativePubKey, err = bech32.Decode(x25519Identity.Recipient().String())
			if err != nil {
				return nil, err
			}
		}

		return &Fido2HmacRecipient{
			Version:      version,
			NativePubKey: nativePubKey,
			RequirePin:   i.RequirePin,
			Salt:         i.Salt,
			CredId:       i.CredId,
			Device:       i.Device,
			Plugin:       i.Plugin,
			UI:           i.UI,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported identity version %x", i.Version)
	}
}

// Perform the HMAC operation to load the secret into memory (requires user presence).
// If the identity has `RequirePin` set to `true`, the device pin must be provided.
// Returns silently without error if secret is already loaded.
func (i *Fido2HmacIdentity) LoadSecret(pin string) error {
	if i.secretKey != nil {
		// already loaded
		return nil
	}

	if i.RequirePin && pin == "" {
		return fmt.Errorf("pin required for this identity")
	}

	err := i.DisplayMessage("Please touch your token...")
	if err != nil {
		return err
	}

	unlockPin := ""
	if i.RequirePin {
		unlockPin = pin
	}

	i.secretKey, err = i.Device.GetHmacSecret(i.CredId, i.Salt, unlockPin)
	if err != nil {
		return err
	}

	err = mlock.Mlock(i.secretKey)
	if err != nil {
		err = i.DisplayMessage(fmt.Sprintf("Warning: Failed to call mlock: %s", err))
		if err != nil {
			return err
		}
	}

	return nil
}

// internal method that returns the pin to avoid re-asking it
func (i *Fido2HmacIdentity) obtainSecretFromToken(pin string) (string, error) {
	if i.Device == nil {
		return pin, fmt.Errorf("device not specified, cannot obtain secret")
	}

	msg := "Please enter your PIN:"
	for attempt := 1; ; attempt++ {
		if i.RequirePin && pin == "" {
			var err error
			pin, err = i.RequestSecret(msg)
			if err != nil {
				return pin, err
			}
		}

		err := i.LoadSecret(pin)
		if err == nil {
			return pin, nil
		}
		if errors.Is(err, libfido2.ErrPinAuthBlocked) {
			return "", fmt.Errorf("too many wrong PINs: remove and reinsert the token, then try again: %w", err)
		}
		var ferr libfido2.Error
		if errors.As(err, &ferr) && ferr.Code == fidoErrPinBlocked {
			return "", fmt.Errorf("the token's PIN is blocked; only a reset, which destroys this credential, clears it: %w", err)
		}
		// The PIN goes back with other errors: the stanza loop reuses it when a stanza only failed to match this token.
		if !i.RequirePin || !errors.Is(err, libfido2.ErrPinInvalid) {
			return pin, err
		}
		if attempt >= maxPinAttempts {
			return "", err
		}
		// A script that reads a secret should not fail on one mistyped PIN; the token's own counter still limits the attempts.
		pin = ""
		msg = "Wrong PIN. Please enter your PIN:"
		if rc, ok := i.Device.(retryCounter); ok {
			if left, rerr := rc.RetryCount(); rerr == nil {
				// The last attempt is left to a deliberate retry: failing it blocks the PIN for good, and only a reset clears that.
				if left <= 1 {
					return "", fmt.Errorf("wrong PIN, %d attempt left before the token blocks the PIN permanently; not asking again: %w", left, err)
				}
				msg = fmt.Sprintf("Wrong PIN, %d attempts left before the token locks. Please enter your PIN:", left)
			}
		}
	}
}

// fidoErrPinBlocked is FIDO_ERR_PIN_BLOCKED, which go-libfido2 returns as a bare libfido2.Error.
const fidoErrPinBlocked = 0x32

// maxPinAttempts matches the three consecutive failures after which a FIDO2 token blocks PIN use until it is reinserted.
const maxPinAttempts = 3

// retryCounter is implemented by devices that can report the remaining PIN attempts.
type retryCounter interface {
	RetryCount() (int, error)
}

// WrapWithLabels implements [age.RecipientWithLabels] for encrypting with an identity
// as recipient. Post-quantum (MLKEM768-X25519) and symmetric (version 1) stanzas
// are labeled "postquantum".
func (i *Fido2HmacIdentity) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	stanzas, err := i.Wrap(fileKey)
	if err != nil {
		return nil, nil, err
	}

	return stanzas, pqLabels(i.Version == 1 || (i.Version == 2 && i.PQ)), nil
}

func (i *Fido2HmacIdentity) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	switch i.Version {
	case 1:
		i.Nonce = make([]byte, 12)
		if _, err := rand.Read(i.Nonce); err != nil {
			return nil, err
		}

		if i.Nonce == nil || len(i.Nonce) != 12 {
			return nil, fmt.Errorf("incomplete identity, missing or invalid nonce for encryption")
		}

		i.Salt = make([]byte, 32)
		if _, err := rand.Read(i.Salt); err != nil {
			return nil, err
		}

		_, err := i.obtainSecretFromToken("")
		if err != nil {
			return nil, err
		}
		defer i.ClearSecret()

		if i.secretKey == nil || len(i.secretKey) != 32 {
			return nil, fmt.Errorf("incomplete identity, missing or invalid secret key")
		}

		aead, err := chacha20poly1305.New(i.secretKey)
		if err != nil {
			return nil, err
		}

		ciphertext := aead.Seal(nil, i.Nonce, fileKey, nil)

		stanzaArgs := make([]string, 2)
		stanzaArgs[0] = b64.EncodeToString(i.Salt)
		stanzaArgs[1] = b64.EncodeToString(i.Nonce)

		stanza := &age.Stanza{
			Type: PLUGIN_NAME,
			Args: stanzaArgs,
			Body: ciphertext,
		}

		return []*age.Stanza{stanza}, nil
	case 2:
		_, err := i.obtainSecretFromToken("")
		if err != nil {
			return nil, err
		}
		defer i.ClearSecret()

		if i.secretKey == nil || len(i.secretKey) != 32 {
			return nil, fmt.Errorf("incomplete identity, missing or invalid secret key")
		}

		recipient, err := i.Recipient()
		if err != nil {
			return nil, err
		}

		if !i.PQ {
			x25519Recipient, err := recipient.X25519Recipient()
			if err != nil {
				return nil, err
			}

			// encrypting with an identity means we can use native stanzas
			return x25519Recipient.Wrap(fileKey)
		}

		hybridRecipient, err := recipient.HybridRecipient()
		if err != nil {
			return nil, err
		}

		return hybridRecipient.Wrap(fileKey)
	default:
		return nil, fmt.Errorf("unsupported recipient version %x", i.Version)
	}
}

func (i *Fido2HmacIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if len(stanzas) == 0 {
		return nil, fmt.Errorf("list of stanzas is empty")
	}

	var pluginStanzas []*Fido2HmacStanza
	var x25519Stanzas []*age.Stanza
	var hybridStanzas []*age.Stanza

	for _, stanza := range stanzas {
		if stanza.Type == PLUGIN_NAME {
			stanzaData, err := ParseFido2HmacStanza(stanza)
			if err != nil {
				return nil, err
			}

			pluginStanzas = append(pluginStanzas, stanzaData)
		} else if stanza.Type == "X25519" && i.Version == 2 {
			x25519Stanzas = append(x25519Stanzas, stanza)
		} else if stanza.Type == "mlkem768x25519" && i.Version == 2 {
			hybridStanzas = append(hybridStanzas, stanza)
		}
	}

	hasStanzas := len(pluginStanzas)+len(x25519Stanzas)+len(hybridStanzas) > 0
	if !hasStanzas {
		// there were stanzas provided, but non of them are compatible
		// with the plugin or the identity version
		return nil, age.ErrIncorrectIdentity
	}

	// this mixes up the indexes, so don't use them for errors
	sort.SliceStable(pluginStanzas, func(k, l int) bool {
		// make sure to first try the identities without pin
		return !pluginStanzas[k].RequirePin
	})

	// only ask once for the pin if needed and store it here temporarily thereafter
	pin := ""

	var err error

	hasX25519Stanzas := len(x25519Stanzas) > 0
	hasHybridStanzas := len(hybridStanzas) > 0

	// if the version is two and there is a cred id we expect to unwrap x25519 stanzas
	if i.Version == 2 && i.CredId != nil && (hasX25519Stanzas || hasHybridStanzas) {
		if i.secretKey == nil {
			pin, err = i.obtainSecretFromToken(pin)
			if err != nil {
				i.ClearSecret()

				if errors.Is(err, libfido2.ErrNoCredentials) {
					// since the cred ID is the same for all stanzas and it does not match the token,
					// we can tell the controller to try the next identity
					return nil, age.ErrIncorrectIdentity
				}

				return nil, err
			}
		}

		if hasX25519Stanzas {
			x25519Identity, err := i.X25519Identity()
			if err != nil {
				return nil, err
			}

			fileKey, err := x25519Identity.Unwrap(x25519Stanzas)
			if err == nil {
				// do not return an error here because it might be that there is
				// still another plugin stanza that does not match the identity,
				// but can decrypt with the fido2 token "standalone"
				return fileKey, nil
			}
		}

		if hasHybridStanzas {
			hybridIdentity, err := i.HybridIdentity()
			if err != nil {
				return nil, err
			}

			fileKey, err := hybridIdentity.Unwrap(hybridStanzas)
			if err == nil {
				// do not return an error here because it might be that there is
				// still another plugin stanza that does not match the identity,
				// but can decrypt with the fido2 token "standalone"
				return fileKey, nil
			}
		}

		i.ClearSecret()
	}

	for _, fidoStanza := range pluginStanzas {
		if fidoStanza.CredId == nil && (i.CredId == nil || fidoStanza.Version != i.Version) {
			// incompatible: cred id needs to exists in either stanza or identity
			// if the stanza contains the cred id, then we can basically ignore the identity
			// because all relevant data is in the stanza. but if the stanza does not include
			// the cred id, then the identity needs to hold it and must have a matching version
			continue
		}

		// some fields need to be copied over from the stanza
		// create a temporary identity with this fields to preserve
		// the original field values of i
		id := *i
		id.Salt = fidoStanza.Salt
		id.Nonce = fidoStanza.Nonce

		// with X25519, we except exactly 32 bytes (43 bytes in b64 encoding)
		id.PQ = len(fidoStanza.NativeShare) != 43

		if i.CredId == nil {
			id.Version = fidoStanza.Version
			id.CredId = fidoStanza.CredId
			id.RequirePin = fidoStanza.RequirePin
		}

		if i.Version != 2 || i.secretKey == nil || !slices.Equal(i.CredId, id.CredId) {
			if (i.RequirePin || fidoStanza.RequirePin) && pin == "" {
				pin, err = i.RequestSecret("Please enter you PIN:")
				if err != nil {
					return nil, err
				}
			}

			// needs to be called for every stanza because at least the salt changed
			pin, err = id.obtainSecretFromToken(pin)
			if err != nil {
				id.ClearSecret()

				if errors.Is(err, libfido2.ErrNoCredentials) {
					// just because this one stanza didn't match the token doesn't mean
					// any of the other stanzas left don't match. do not error here early!
					continue
				}

				return nil, err
			}
		}

		defer id.ClearSecret()

		switch id.Version {
		case 1:
			aead, err := chacha20poly1305.New(id.secretKey)
			if err != nil {
				return nil, err
			}

			plaintext, err := aead.Open(nil, id.Nonce, fidoStanza.Body, nil)
			if err != nil {
				continue
			}

			err = mlock.Mlock(plaintext)
			if err != nil {
				return nil, err
			}

			return plaintext, nil
		case 2:
			if !id.PQ {
				x25519Identity, err := id.X25519Identity()
				if err != nil {
					return nil, err
				}

				return x25519Identity.Unwrap([]*age.Stanza{&age.Stanza{
					Type: "X25519",
					Args: []string{string(fidoStanza.NativeShare)},
					Body: fidoStanza.Body,
				}})
			}

			hybridIdentity, err := id.HybridIdentity()
			if err != nil {
				return nil, err
			}

			// TODO: double check if error handling needs to be customized here

			return hybridIdentity.Unwrap([]*age.Stanza{&age.Stanza{
				Type: "mlkem768x25519",
				Args: []string{string(fidoStanza.NativeShare)},
				Body: fidoStanza.Body,
			}})
		default:
			return nil, fmt.Errorf("unsupported identity version %x", i.Version)
		}
	}

	return nil, age.ErrIncorrectIdentity
}

func (i *Fido2HmacIdentity) ClearSecret() {
	if i.secretKey != nil {
		for j := 0; j < cap(i.secretKey); j++ {
			i.secretKey[j] = 0
		}
	}

	i.secretKey = nil
}

func (i *Fido2HmacIdentity) DisplayMessage(msg string) error {
	if i.Plugin == nil && i.UI == nil {
		return fmt.Errorf("no plugin or UI for user interactions specified")
	}

	if i.Plugin != nil {
		return i.Plugin.DisplayMessage(msg)
	}

	return i.UI.DisplayMessage(PLUGIN_NAME, msg+"\n")
}

func (i *Fido2HmacIdentity) RequestSecret(msg string) (result string, err error) {
	if i.Plugin == nil && i.UI == nil {
		return "", fmt.Errorf("no plugin or UI for user interactions specified")
	}

	if i.Plugin != nil {
		return i.Plugin.RequestValue(msg, true)
	}

	return i.UI.RequestValue(PLUGIN_NAME, msg, true)
}

func (i *Fido2HmacIdentity) String() string {
	requirePinByte := byte(0)
	if i.RequirePin {
		requirePinByte = byte(1)
	}

	version := make([]byte, 2)
	binary.BigEndian.PutUint16(version, i.Version)

	switch i.Version {
	case 1:
		data := slices.Concat(
			version,
			[]byte{requirePinByte},
			i.CredId,
		)

		s, _ := bech32.Encode(IDENTITY_HRP, data)

		return strings.ToUpper(s)
	case 2:
		data := slices.Concat(
			version,
			[]byte{requirePinByte},
			i.Salt,
			i.CredId,
		)

		s, _ := bech32.Encode(IDENTITY_HRP, data)

		return strings.ToUpper(s)
	default:
		return ""
	}
}
