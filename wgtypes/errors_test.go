package wgtypes_test

import (
	"errors"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestDeviceError(t *testing.T) {
	err := &wgtypes.DeviceError{Errno: 42}

	if err.Error() != "wguser: errno=42" {
		t.Fatalf("unexpected error message: %q", err.Error())
	}

	// The device-reported errno must remain identifiable through errors.As so
	// callers do not have to parse an error string.
	var derr *wgtypes.DeviceError
	if !errors.As(error(err), &derr) {
		t.Fatal("expected errors.As to match *wgtypes.DeviceError")
	}

	if derr.Errno != 42 {
		t.Fatalf("unexpected errno: got %d, want 42", derr.Errno)
	}
}
