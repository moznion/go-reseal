package managed

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/moznion/go-reseal"
	"github.com/moznion/go-reseal/internal/sealed"
)

// classified maps every class of internal/sealed to the core's sentinel and
// produces the text the core produces. An error of another type is not
// quoted. The core has the same test for its own copy of the mapping.
func TestClassified(t *testing.T) {
	if err := classified(nil); err != nil {
		t.Fatalf("nil: %v", err)
	}
	sentinels := []error{
		reseal.ErrInvalidConfig, reseal.ErrInvalidScope, reseal.ErrInvalidFormat, reseal.ErrInvalidLength,
		reseal.ErrKeyUnavailable, reseal.ErrEncryptionExpired, reseal.ErrAuthenticationFailed, reseal.ErrUsageDenied,
		ErrInvalidConfig, ErrUsageUnavailable, ErrClosed, ErrLeaseExpired, ErrStoreUnavailable,
	}
	for _, tc := range []struct {
		class sealed.Class
		want  error
		text  string
	}{
		{sealed.InvalidFormat, reseal.ErrInvalidFormat, "reseal: invalid ciphertext format: detail 1"},
		{sealed.InvalidLength, reseal.ErrInvalidLength, "reseal: invalid length: detail 2"},
		{sealed.KeyUnavailable, reseal.ErrKeyUnavailable, "reseal: key unavailable: detail 3"},
		{sealed.AuthenticationFailed, reseal.ErrAuthenticationFailed, "reseal: authentication failed: detail 4"},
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
		if wrapped := classified(fmt.Errorf("wrapped: %w", in)); !errors.Is(wrapped, tc.want) || wrapped.Error() != tc.text {
			t.Errorf("class %d wrapped: %v", tc.class, wrapped)
		}
	}
	if got := classified(&sealed.Error{Class: 99, Detail: "x"}); !errors.Is(got, reseal.ErrInvalidFormat) {
		t.Errorf("unknown class: %v", got)
	}

	const marker = "SECRET-unrelated-cause"
	cause := errors.New("driver: " + marker)
	got := classified(cause)
	if !errors.Is(got, reseal.ErrInvalidFormat) || errors.Is(got, cause) || errors.Unwrap(errors.Unwrap(got)) != nil {
		t.Fatalf("unrelated error: %#v", got)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", got, got, got), marker) {
		t.Fatalf("the unrelated cause is exposed: %#v", got)
	}
}
