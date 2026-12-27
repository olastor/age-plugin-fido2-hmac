package plugin

import (
	"encoding/binary"
	"fmt"
	"slices"

	"filippo.io/age"
	"github.com/olastor/age-plugin-fido2-hmac/internal/bech32"
)

func (r *Fido2HmacRecipient) X25519Recipient() (*age.X25519Recipient, error) {
	recipientStr, _ := bech32.Encode("age", r.NativePubKey)
	// Non-post-quantum recipients stay supported for compatibility.
	return age.ParseX25519Recipient(recipientStr) //nolint:staticcheck // SA1019: deliberate
}

func (r *Fido2HmacRecipient) HybridRecipient() (*age.HybridRecipient, error) {
	recipientStr, _ := bech32.Encode("age1pq", r.NativePubKey)
	return age.ParseHybridRecipient(recipientStr)
}

func (r *Fido2HmacRecipient) String() string {
	requirePinByte := byte(0)
	if r.RequirePin {
		requirePinByte = byte(1)
	}

	version := make([]byte, 2)
	binary.BigEndian.PutUint16(version, r.Version)

	switch r.Version {
	case 1:
		data := slices.Concat(
			version,
			[]byte{requirePinByte},
			r.CredId,
		)

		s, _ := bech32.Encode(RECIPIENT_HRP, data)
		return s
	case 2, 3:
		data := slices.Concat(
			version,
			r.NativePubKey,
			[]byte{requirePinByte},
			r.Salt,
			r.CredId,
		)

		s, _ := bech32.Encode(RECIPIENT_HRP, data)
		return s
	default:
		return ""
	}
}

// WrapWithLabels implements [age.RecipientWithLabels]. Version 3 recipients
// wrap with MLKEM768-X25519 and are labeled "postquantum" like the native
// age hybrid recipient, so that age does not warn about missing pq protection.
// Version 1 recipients are symmetric (ChaCha20-Poly1305 with the hmac-secret)
// and are labeled "postquantum" like age's scrypt recipient.
func (r *Fido2HmacRecipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	stanzas, err := r.Wrap(fileKey)
	if err != nil {
		return nil, nil, err
	}

	return stanzas, pqLabels(r.Version == 1 || r.Version == 3), nil
}

func pqLabels(pq bool) []string {
	if pq {
		return []string{"postquantum"}
	}

	return nil
}

func (r *Fido2HmacRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	switch r.Version {
	case 1:
		identity := &Fido2HmacIdentity{
			Version:    1,
			RequirePin: r.RequirePin,
			CredId:     r.CredId,
			Plugin:     r.Plugin,
			UI:         r.UI,
			Device:     r.Device,
		}

		stanzas, err := identity.Wrap(fileKey)
		if err != nil {
			return nil, err
		}

		requirePinByte := byte(0)
		if r.RequirePin {
			requirePinByte = byte(1)
		}

		stanzas[0].Args = append(
			stanzas[0].Args,
			b64.EncodeToString([]byte{requirePinByte}),
			b64.EncodeToString(identity.CredId),
		)

		return stanzas, nil
	case 2, 3:
		var nativeStanzas []*age.Stanza
		if r.Version == 2 {
			x25519Recipient, err := r.X25519Recipient()
			if err != nil {
				return nil, err
			}

			nativeStanzas, err = x25519Recipient.Wrap(fileKey)
			if err != nil {
				return nil, err
			}
		} else {
			hybridRecipient, err := r.HybridRecipient()
			if err != nil {
				return nil, err
			}

			nativeStanzas, err = hybridRecipient.Wrap(fileKey)
			if err != nil {
				return nil, err
			}
		}

		requirePinByte := byte(0)
		if r.RequirePin {
			requirePinByte = byte(1)
		}

		version := make([]byte, 2)
		binary.BigEndian.PutUint16(version, uint16(STANZA_FORMAT_VERSION))

		stanzaArgs := make([]string, 5)
		stanzaArgs[0] = b64.EncodeToString(version)
		stanzaArgs[1] = nativeStanzas[0].Args[0]
		stanzaArgs[2] = b64.EncodeToString([]byte{requirePinByte})
		stanzaArgs[3] = b64.EncodeToString(r.Salt)
		stanzaArgs[4] = b64.EncodeToString(r.CredId)

		stanza := &age.Stanza{
			Type: PLUGIN_NAME,
			Args: stanzaArgs,
			Body: nativeStanzas[0].Body,
		}

		return []*age.Stanza{stanza}, nil
	default:
		return nil, fmt.Errorf("cannot to wrap to recipient with format version %x", r.Version)
	}
}
