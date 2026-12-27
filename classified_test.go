package reseal

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/moznion/go-reseal/internal/sealed"
)

// classified maps every class of internal/sealed to its public sentinel and
// keeps the detail text. An error of another type is not quoted.
func TestClassified(t *testing.T) {
	if err := classified(nil); err != nil {
		t.Fatalf("nil: %v", err)
	}
	sentinels := []error{
		ErrInvalidConfig, ErrInvalidScope, ErrInvalidFormat, ErrInvalidLength,
		ErrKeyUnavailable, ErrEncryptionExpired, ErrAuthenticationFailed, ErrUsageDenied,
	}
	for _, tc := range []struct {
		class sealed.Class
		want  error
		text  string
	}{
		{sealed.InvalidFormat, ErrInvalidFormat, "reseal: invalid ciphertext format: detail 1"},
		{sealed.InvalidLength, ErrInvalidLength, "reseal: invalid length: detail 2"},
		{sealed.KeyUnavailable, ErrKeyUnavailable, "reseal: key unavailable: detail 3"},
		{sealed.AuthenticationFailed, ErrAuthenticationFailed, "reseal: authentication failed: detail 4"},
	} {
		in := &sealed.Error{Class: tc.class, Detail: fmt.Sprintf("detail %d", tc.class)}
		got := classified(in)
		if got.Error() != tc.text {
			t.Errorf("class %d: text %q, want %q", tc.class, got, tc.text)
		}
		for _, s := range sentinels {
			if errors.Is(got, s) != (s == tc.want) {
				t.Errorf("class %d: errors.Is(%v) = %v", tc.class, s, errors.Is(got, s))
			}
		}
		// Also when the error arrives wrapped.
		if wrapped := classified(fmt.Errorf("wrapped: %w", in)); !errors.Is(wrapped, tc.want) || wrapped.Error() != tc.text {
			t.Errorf("class %d wrapped: %v", tc.class, wrapped)
		}
	}

	// A class this package does not know fails closed as an invalid format.
	if got := classified(&sealed.Error{Class: 99, Detail: "x"}); !errors.Is(got, ErrInvalidFormat) {
		t.Errorf("unknown class: %v", got)
	}

	const marker = "SECRET-unrelated-cause"
	cause := errors.New("driver: " + marker)
	got := classified(cause)
	if !errors.Is(got, ErrInvalidFormat) || errors.Is(got, cause) || errors.Unwrap(errors.Unwrap(got)) != nil {
		t.Fatalf("unrelated error: %#v", got)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", got, got, got), marker) {
		t.Fatalf("the unrelated cause is exposed: %#v", got)
	}
}
