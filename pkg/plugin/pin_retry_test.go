package plugin

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	page "filippo.io/age/plugin"
	"github.com/olastor/go-libfido2"
)

// pinDevice answers GetHmacSecret from a list of results, one per call, and reports a fixed retry count.
type pinDevice struct {
	MockFido2Device
	results []error
	calls   int
	left    int
}

func (d *pinDevice) GetHmacSecret(_, _ []byte, _ string) ([]byte, error) {
	err := d.results[d.calls]
	d.calls++
	if err != nil {
		return nil, err
	}
	return make([]byte, 32), nil
}

func (d *pinDevice) RetryCount() (int, error) { return d.left, nil }

func runPin(t *testing.T, dev *pinDevice) (prompts []string, err error) {
	t.Helper()
	ui := &page.ClientUI{
		RequestValue:   func(_, prompt string, _ bool) (string, error) { prompts = append(prompts, prompt); return "0000", nil },
		DisplayMessage: func(_, _ string) error { return nil },
	}
	id := &Fido2HmacIdentity{Version: 2, RequirePin: true, CredId: []byte{1}, Salt: make([]byte, 32), UI: ui, Device: dev}
	_, err = id.obtainSecretFromToken("")
	id.ClearSecret()
	return prompts, err
}

var errInvalid = fmt.Errorf("failed to get assertion: %w", libfido2.ErrPinInvalid)

func TestWrongPinIsAskedAgainWithAttemptsLeft(t *testing.T) {
	prompts, err := runPin(t, &pinDevice{results: []error{errInvalid, nil}, left: 7})
	if err != nil {
		t.Fatalf("expected success after a second PIN, got %v", err)
	}
	if len(prompts) != 2 || !strings.Contains(prompts[1], "7 attempts left") {
		t.Fatalf("expected a second prompt naming 7 attempts left, got %q", prompts)
	}
}

func TestWrongPinStopsAfterThreeAttempts(t *testing.T) {
	prompts, err := runPin(t, &pinDevice{results: []error{errInvalid, errInvalid, errInvalid, nil}, left: 5})
	if !errors.Is(err, libfido2.ErrPinInvalid) || len(prompts) != 3 {
		t.Fatalf("expected ErrPinInvalid after 3 prompts, got %d prompts, %v", len(prompts), err)
	}
}

func TestPinAuthBlockedIsNotRetried(t *testing.T) {
	prompts, err := runPin(t, &pinDevice{results: []error{libfido2.ErrPinAuthBlocked, nil}, left: 5})
	if !errors.Is(err, libfido2.ErrPinAuthBlocked) || len(prompts) != 1 || !strings.Contains(err.Error(), "reinsert") {
		t.Fatalf("expected one prompt and a reinsert hint, got %d prompts, %v", len(prompts), err)
	}
}

func TestOtherErrorsAreNotRetried(t *testing.T) {
	prompts, err := runPin(t, &pinDevice{results: []error{libfido2.ErrNoCredentials, nil}, left: 5})
	if !errors.Is(err, libfido2.ErrNoCredentials) || len(prompts) != 1 {
		t.Fatalf("expected ErrNoCredentials after one prompt, got %d prompts, %v", len(prompts), err)
	}
}

func TestLastAttemptIsNotUsedUp(t *testing.T) {
	prompts, err := runPin(t, &pinDevice{results: []error{errInvalid, nil}, left: 1})
	if !errors.Is(err, libfido2.ErrPinInvalid) || len(prompts) != 1 || !strings.Contains(err.Error(), "permanently") {
		t.Fatalf("expected no second prompt with one attempt left, got %d prompts, %v", len(prompts), err)
	}
}

func TestPermanentBlockIsNotRetried(t *testing.T) {
	prompts, err := runPin(t, &pinDevice{results: []error{libfido2.Error{Code: fidoErrPinBlocked}, nil}, left: 0})
	if len(prompts) != 1 || err == nil || !strings.Contains(err.Error(), "reset") {
		t.Fatalf("expected one prompt and a reset hint, got %d prompts, %v", len(prompts), err)
	}
}

func TestPinIsKeptWhenTheStanzaDoesNotMatch(t *testing.T) {
	ui := &page.ClientUI{RequestValue: func(_, _ string, _ bool) (string, error) { return "1234", nil }, DisplayMessage: func(_, _ string) error { return nil }}
	id := &Fido2HmacIdentity{Version: 2, RequirePin: true, CredId: []byte{1}, Salt: make([]byte, 32), UI: ui, Device: &pinDevice{results: []error{libfido2.ErrNoCredentials}}}
	pin, err := id.obtainSecretFromToken("")
	if !errors.Is(err, libfido2.ErrNoCredentials) || pin != "1234" {
		t.Fatalf("expected the PIN back with ErrNoCredentials, got %q, %v", pin, err)
	}
}
