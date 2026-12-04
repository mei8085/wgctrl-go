package wgtypes

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"testing"
)

func TestErrorIdentityIsAndUnwrap(t *testing.T) {
	// The protocol cause is a raw errno, exactly as delivered by a kernel
	// netlink error reply or decoded from a userspace "errno=" reply.
	cause := syscall.Errno(22) // EINVAL

	err := &Error{
		Kind:   ErrorKindInvalidConfig,
		Op:     "configure device",
		Device: "wg0",
		Cause:  cause,
	}

	// Stable sentinel identity.
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatal("expected errors.Is(err, ErrInvalidConfig)")
	}
	if errors.Is(err, ErrPermissionDenied) {
		t.Fatal("invalid-config error must not match permission sentinel")
	}
	if errors.Is(err, ErrDeviceNotFound) {
		t.Fatal("invalid-config error must not match device-not-found sentinel")
	}

	// Standard-library predicates remain usable for the two filesystem-like
	// identities; invalid configuration matches neither.
	if errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid-config error must not match os permission/not-exist: %v", err)
	}

	// The precise protocol reason survives unwrapping.
	var errno syscall.Errno
	if !errors.As(err, &errno) || int(errno) != 22 {
		t.Fatalf("expected preserved EINVAL cause, got: %v", err)
	}
	if errors.Unwrap(err) != cause {
		t.Fatal("Unwrap must return the preserved Cause")
	}

	// Caller wrapping must not destroy identity or cause queryability.
	wrapped := fmt.Errorf("caller configuration layer: %w", err)
	if !errors.Is(wrapped, ErrInvalidConfig) {
		t.Fatal("identity must survive caller wrapping")
	}
	if !errors.As(wrapped, &errno) || int(errno) != 22 {
		t.Fatal("protocol errno must survive caller wrapping")
	}
}

func TestErrorIdentityOsPredicates(t *testing.T) {
	tests := []struct {
		name     string
		kind     ErrorKind
		sentinel error
		osTarget error
	}{
		{
			name:     "permission",
			kind:     ErrorKindPermissionDenied,
			sentinel: ErrPermissionDenied,
			osTarget: os.ErrPermission,
		},
		{
			name:     "device not found",
			kind:     ErrorKindDeviceNotFound,
			sentinel: ErrDeviceNotFound,
			osTarget: os.ErrNotExist,
		},
		{
			name:     "invalid config",
			kind:     ErrorKindInvalidConfig,
			sentinel: ErrInvalidConfig,
			osTarget: nil,
		},
		{
			name:     "unknown",
			kind:     ErrorKindUnknown,
			sentinel: nil,
			osTarget: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := &Error{Kind: tt.kind, Op: "configure device", Device: "wg0"}

			if tt.sentinel != nil && !errors.Is(err, tt.sentinel) {
				t.Fatalf("expected match against %v", tt.sentinel)
			}
			if tt.sentinel == nil {
				for _, s := range []error{ErrPermissionDenied, ErrDeviceNotFound, ErrInvalidConfig} {
					if errors.Is(err, s) {
						t.Fatalf("unknown kind must not match sentinel %v", s)
					}
				}
			}

			if tt.osTarget != nil && !errors.Is(err, tt.osTarget) {
				t.Fatalf("expected errors.Is(err, %v)", tt.osTarget)
			}

			// Identity must never be inferred from the rendered string: the
			// kind value itself is the identity.
			if got := err.Kind; got != tt.kind {
				t.Fatalf("kind round trip: got %v want %v", got, tt.kind)
			}
			if err.Error() == "" {
				t.Fatal("Error() must produce a diagnostic message")
			}
		})
	}
}

func TestErrorKindStringDistinct(t *testing.T) {
	seen := make(map[string]ErrorKind)
	for _, k := range []ErrorKind{
		ErrorKindUnknown,
		ErrorKindPermissionDenied,
		ErrorKindDeviceNotFound,
		ErrorKindInvalidConfig,
	} {
		s := k.String()
		if s == "" {
			t.Fatalf("empty string for kind %d", k)
		}
		if prev, ok := seen[s]; ok {
			t.Fatalf("kind strings collide: %q for %d and %d", s, prev, k)
		}
		seen[s] = k
	}
}
