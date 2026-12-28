package plugin

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	page "filippo.io/age/plugin"
	"github.com/olastor/age-plugin-fido2-hmac/internal/bech32"
	"golang.org/x/crypto/chacha20poly1305"
)

var b64 = base64.RawStdEncoding.Strict()

const (
	PLUGIN_NAME                  = "fido2-hmac"
	RECIPIENT_HRP                = "age1" + PLUGIN_NAME
	IDENTITY_HRP                 = "age-plugin-" + PLUGIN_NAME + "-"
	RELYING_PARTY                = "age-encryption.org"
	STANZA_FORMAT_VERSION uint16 = 2
)

type Fido2HmacRecipient struct {
	Version      uint16
	NativePubKey []byte
	RequirePin   bool
	Salt         []byte
	CredId       []byte

	// one of these is required for user interactions, Plugin will be tried first
	Plugin *page.Plugin
	UI     *page.ClientUI

	// only when the version is 1, the device must be set
	Device Fido2Device
}

type Fido2HmacIdentity struct {
	Version    uint16
	secretKey  []byte
	RequirePin bool
	Salt       []byte
	CredId     []byte

	// flag whether to or not to use MLKEM768X25519 instead of X25519
	PQ bool

	// one of these is required for user interactions, Plugin will be tried first
	Plugin *page.Plugin
	UI     *page.ClientUI

	Nonce  []byte
	Device Fido2Device
}

// data structure for stanza with parsed args
type Fido2HmacStanza struct {
	Version     uint16
	RequirePin  bool
	Salt        []byte
	CredId      []byte
	NativeShare string // X25519 ephemeral share or MLKEM768X25519 enc
	Nonce       []byte
	Body        []byte
}

// Checks if an identity is a "data-less" identity. This method is backwards-compatible with older plugin versions that used a custom "magic" identity.
func IsDatalessIdentity(identity string) bool {
	// the first one is the legacy special identity of this plugin
	// the second one is the identity passed from age when using -j
	return identity == "AGE-PLUGIN-FIDO2-HMAC-1VE5KGMEJ945X6CTRM2TF76" || identity == "AGE-PLUGIN-FIDO2-HMAC-188VDVA"
}

func ParseFido2HmacRecipient(recipient string) (*Fido2HmacRecipient, error) {
	hrp, data, err := bech32.Decode(recipient)
	if err != nil {
		return nil, err
	}

	if hrp != RECIPIENT_HRP {
		return nil, fmt.Errorf("malformed recipient %s: invalid type %s", recipient, hrp)
	}

	if len(data) < 2 {
		return nil, fmt.Errorf("malformed recipient: missing version")
	}

	format_version := binary.BigEndian.Uint16(data[0:2])

	// MLKEM768X25519 public key is 1216 bytes (1184 ML-KEM-768 + 32 X25519)
	const pqPubKeySize = 1216
	minLength := map[uint16]int{1: 3, 2: 67, 3: 2 + pqPubKeySize + 1 + 32}
	if n, ok := minLength[format_version]; ok && len(data) < n {
		return nil, fmt.Errorf("malformed recipient: too short for version %d", format_version)
	}

	switch format_version {
	case 1:
		return &Fido2HmacRecipient{
			Version:      1,
			NativePubKey: nil,
			RequirePin:   data[2] == byte(1),
			Salt:         nil,
			CredId:       data[3:],
		}, nil
	case 2:
		return &Fido2HmacRecipient{
			Version:      2,
			NativePubKey: data[2:34],
			RequirePin:   data[34] == byte(1),
			Salt:         data[35:67],
			CredId:       data[67:],
		}, nil
	case 3:
		return &Fido2HmacRecipient{
			Version:      3,
			NativePubKey: data[2 : 2+pqPubKeySize],
			RequirePin:   data[2+pqPubKeySize] == byte(1),
			Salt:         data[2+pqPubKeySize+1 : 2+pqPubKeySize+1+32],
			CredId:       data[2+pqPubKeySize+1+32:],
		}, nil
	default:
		return nil, fmt.Errorf("unsupported recipient version %x", format_version)
	}
}

func ParseFido2HmacIdentity(identity string) (*Fido2HmacIdentity, error) {
	if IsDatalessIdentity(identity) {
		return &Fido2HmacIdentity{
			Version: 2,
		}, nil
	}

	hrp, data, err := bech32.Decode(strings.ToLower(identity))
	if err != nil {
		return nil, err
	}

	if hrp != IDENTITY_HRP {
		return nil, fmt.Errorf("malformed identity %s: invalid type %s", identity, hrp)
	}

	if len(data) < 2 {
		return nil, fmt.Errorf("malformed identity: missing version")
	}

	format_version := binary.BigEndian.Uint16(data[0:2])

	minLength := map[uint16]int{1: 3, 2: 35}
	if n, ok := minLength[format_version]; ok && len(data) < n {
		return nil, fmt.Errorf("malformed identity: too short for version %d", format_version)
	}

	switch format_version {
	case 1:
		return &Fido2HmacIdentity{
			Version:    1,
			secretKey:  nil,
			RequirePin: data[2] == byte(1),
			Salt:       nil,
			CredId:     data[3:],
		}, nil
	case 2:
		return &Fido2HmacIdentity{
			Version:    2,
			secretKey:  nil,
			RequirePin: data[2] == byte(1),
			Salt:       data[3:35],
			CredId:     data[35:],
		}, nil
	default:
		return nil, fmt.Errorf("unsupported identity version %x", format_version)
	}
}

func ParseFido2HmacStanza(stanza *age.Stanza) (*Fido2HmacStanza, error) {
	stanzaData := &Fido2HmacStanza{Body: stanza.Body}

	if len(stanza.Args) == 0 {
		return nil, fmt.Errorf("stanza has no arguments")
	}

	stanzaVersionBytes, err := b64.DecodeString(stanza.Args[0])
	if err != nil {
		return nil, err
	}

	// v1 format has no stanza version, so it's recognized by length of salt instead
	switch len(stanzaVersionBytes) {
	case 32:
		stanzaData.Version = 1
	case 2:
		stanzaData.Version = binary.BigEndian.Uint16(stanzaVersionBytes)
	default:
		return nil, fmt.Errorf("stanza version is malformed")
	}

	switch stanzaData.Version {
	case 1:
		if len(stanza.Args) != 2 && len(stanza.Args) != 4 {
			return nil, fmt.Errorf("invalid length of stanza args: %d", len(stanza.Args))
		}

		stanzaData.Salt, err = b64.DecodeString(stanza.Args[0])
		if err != nil {
			return nil, fmt.Errorf("salt in stanza is malformed")
		}

		stanzaData.Nonce, err = b64.DecodeString(stanza.Args[1])
		if err != nil || len(stanzaData.Nonce) != chacha20poly1305.NonceSize {
			return nil, fmt.Errorf("nonce in stanza is malformed")
		}

		if len(stanza.Args) == 4 {
			stanzaData.RequirePin = stanza.Args[2] == "AQ"
			stanzaData.CredId, err = b64.DecodeString(stanza.Args[3])
			if err != nil {
				return nil, fmt.Errorf("cred id in stanza is malformed")
			}
		}
	case 2:
		if len(stanza.Args) != 5 {
			return nil, fmt.Errorf("invalid length of stanza args: %d", len(stanza.Args))
		}

		stanzaData.NativeShare = stanza.Args[1]

		requirePin, err := b64.DecodeString(stanza.Args[2])
		if err != nil || len(requirePin) != 1 {
			return nil, fmt.Errorf("require pin flag in stanza is malformed")
		}
		stanzaData.RequirePin = requirePin[0] == byte(1)

		stanzaData.Salt, err = b64.DecodeString(stanza.Args[3])
		if err != nil {
			return nil, fmt.Errorf("salt in stanza is malformed")
		}

		stanzaData.CredId, err = b64.DecodeString(stanza.Args[4])
		if err != nil {
			return nil, fmt.Errorf("cred id in stanza is malformed")
		}

	default:
		return nil, fmt.Errorf("unsupported stanza version %d", stanzaData.Version)
	}

	return stanzaData, nil
}

// Parses a file with multiple identites.
// based on https://github.com/FiloSottile/age/blob/b8564adb6d58329b8a3e267360ca2b0abc4efe1d/parse.go#L74
func ParseIdentities(f io.Reader) ([]*Fido2HmacIdentity, error) {
	const privateKeySizeLimit = 1 << 24 // 16 MiB
	var ids []*Fido2HmacIdentity
	scanner := bufio.NewScanner(io.LimitReader(f, privateKeySizeLimit))
	var n int
	for scanner.Scan() {
		n++
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		if !strings.HasPrefix(line, "AGE-PLUGIN-FIDO2-HMAC-") {
			return nil, fmt.Errorf("error at line %d: unknown identity type, expected AGE-PLUGIN-FIDO2-HMAC-", n)
		}
		if !utf8.ValidString(line) {
			return nil, fmt.Errorf("identities file is not valid UTF-8")
		}
		i, err := ParseFido2HmacIdentity(line)
		if err != nil {
			return nil, fmt.Errorf("error at line %d: %v", n, err)
		}
		ids = append(ids, i)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to read identities file: %v", err)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no identities found")
	}
	return ids, nil
}
