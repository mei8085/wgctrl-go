package wgerr

import (
	"errors"
	"fmt"
	"syscall"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestKindForErrnoProtocolIdentity(t *testing.T) {
	// The numeric errno values are the WireGuard protocol identity shared by
	// the kernel generic-netlink replies and the userspace UAPI "errno="
	// replies. The classifier must not consult error strings.
	tests := []struct {
		name  string
		errno int
		want  wgtypes.ErrorKind
	}{
		{"EPERM insufficient privileges", errnoEPERM, wgtypes.ErrorKindPermissionDenied},
		{"EACCES socket/access denied", errnoEACCES, wgtypes.ErrorKindPermissionDenied},
		{"ENOENT control socket/device absent", errnoENOENT, wgtypes.ErrorKindDeviceNotFound},
		{"ENODEV no such WireGuard device", errnoENODEV, wgtypes.ErrorKindDeviceNotFound},
		{"ENOTSUP not a WireGuard device / unsupported", errnoENOTSUP, wgtypes.ErrorKindDeviceNotFound},
		{"EINVAL parameter rejected", errnoEINVAL, wgtypes.ErrorKindInvalidConfig},
		{"ERANGE parameter out of range", errnoERANGE, wgtypes.ErrorKindInvalidConfig},
		{"unknown protocol code stays unknown", 4242, wgtypes.ErrorKindUnknown},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := KindForErrno(tt.errno); got != tt.want {
				t.Fatalf("KindForErrno(%d) = %v, want %v", tt.errno, got, tt.want)
			}
		})
	}
}

func TestNewFromErrnoPreservesReason(t *testing.T) {
	err := NewFromErrno(errnoEINVAL, OpConfigureDevice, "wg0")

	var we *wgtypes.Error
	if !errors.As(err, &we) {
		t.Fatalf("expected *wgtypes.Error, got %T", err)
	}
	if we.Kind != wgtypes.ErrorKindInvalidConfig {
		t.Fatalf("unexpected kind: %v", we.Kind)
	}
	if we.Op != OpConfigureDevice || we.Device != "wg0" {
		t.Fatalf("unexpected context: op=%q device=%q", we.Op, we.Device)
	}

	var errno syscall.Errno
	if !errors.As(err, &errno) || int(errno) != errnoEINVAL {
		t.Fatalf("expected queryable EINVAL cause, got: %v", err)
	}
	if !errors.Is(err, wgtypes.ErrInvalidConfig) {
		t.Fatal("expected sentinel identity match")
	}
}

func TestWrapPreservesChainAndClassifies(t *testing.T) {
	// Simulate a kernel netlink error chain: an OpError-like wrapper around a
	// raw protocol errno, then an outer wrap by an intermediate layer.
	protocolCause := fmt.Errorf("netlink receive: %w", syscall.Errno(errnoEPERM))
	chained := fmt.Errorf("backend: %w", protocolCause)

	err := Wrap(chained, OpConfigureDevice, "wg0")

	var we *wgtypes.Error
	if !errors.As(err, &we) {
		t.Fatalf("expected *wgtypes.Error, got %T", err)
	}
	if we.Kind != wgtypes.ErrorKindPermissionDenied {
		t.Fatalf("expected permission identity, got %v", we.Kind)
	}
	if !errors.Is(err, wgtypes.ErrPermissionDenied) {
		t.Fatal("expected permission sentinel through wrapping")
	}
	if !errors.Is(err, syscall.Errno(errnoEPERM)) {
		t.Fatal("raw protocol errno must remain queryable through the chain")
	}

	// A chain without any errno is retained as an unknown identity rather
	// than being mistaken for success or a known failure.
	plain := errors.New("unexpected transport failure")
	unknown := Wrap(plain, OpConfigureDevice, "wg0")
	var uwe *wgtypes.Error
	if !errors.As(unknown, &uwe) || uwe.Kind != wgtypes.ErrorKindUnknown {
		t.Fatalf("expected unknown identity for non-errno error, got: %v", unknown)
	}
	if !errors.Is(unknown, plain) {
		t.Fatal("original cause must be preserved")
	}
	for _, s := range []error{wgtypes.ErrPermissionDenied, wgtypes.ErrDeviceNotFound, wgtypes.ErrInvalidConfig} {
		if errors.Is(unknown, s) {
			t.Fatalf("unknown error must not match known sentinel %v", s)
		}
	}

	if Wrap(nil, OpConfigureDevice, "wg0") != nil {
		t.Fatal("Wrap(nil) must return nil")
	}
}

func TestErrnoOf(t *testing.T) {
	if n, ok := ErrnoOf(syscall.Errno(errnoENODEV)); !ok || n != errnoENODEV {
		t.Fatalf("expected errno %d, got n=%d ok=%v", errnoENODEV, n, ok)
	}
	if _, ok := ErrnoOf(errors.New("no errno")); ok {
		t.Fatal("expected no errno in plain error")
	}
}
