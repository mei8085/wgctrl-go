package wguser

import (
	"errors"
	"io"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestGetDeviceTruncatedReply(t *testing.T) {
	// A get reply that ends before the terminating empty line must fail
	// rather than produce a partial Device.
	c, done := testClient(t, []byte("private_key=0000000000000000000000000000000000000000000000000000000000000000\nlisten_port=51820\n"))
	defer done()

	_, err := c.Device(testDevice)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF for truncated get reply, but got: %v", err)
	}
}

func TestGetDeviceExtensionFields(t *testing.T) {
	// Unknown keys, including values that contain '=', must not prevent a
	// successful device read, keeping the client compatible with devices that
	// implement protocol extensions.
	res := []byte(strings.Join([]string{
		"private_key=0000000000000000000000000000000000000000000000000000000000000000",
		"listen_port=51820",
		"future_feature=some=value=with=equals",
		"errno=0",
		"",
		"",
	}, "\n"))

	c, done := testClient(t, res)
	defer done()

	d, err := c.Device(testDevice)
	if err != nil {
		t.Fatalf("failed to read device with extension fields: %v", err)
	}

	if d.ListenPort != 51820 {
		t.Fatalf("unexpected listen port: got %d, want 51820", d.ListenPort)
	}
}

func TestGetDeviceErrorIdentity(t *testing.T) {
	// The errno reported by the device must survive as a typed error through
	// the device read path.
	c, done := testClient(t, []byte("errno=2\n\n"))
	defer done()

	_, err := c.Device(testDevice)
	var derr *wgtypes.DeviceError
	if !errors.As(err, &derr) {
		t.Fatalf("expected *wgtypes.DeviceError, but got: %T %v", err, err)
	}
	if derr.Errno != 2 {
		t.Fatalf("unexpected errno: got %d, want 2", derr.Errno)
	}
}

func TestGetDeviceMissingErrno(t *testing.T) {
	// A complete but malformed reply that never reports errno is an error,
	// not a silently successful device.
	c, done := testClient(t, []byte("listen_port=51820\n\n"))
	defer done()

	if _, err := c.Device(testDevice); err == nil {
		t.Fatal("expected an error for a reply missing errno, but got none")
	}
}

func TestDeviceErrorType(t *testing.T) {
	// Sanity check the error's identity and message.
	err := &wgtypes.DeviceError{Errno: 42}

	var derr *wgtypes.DeviceError
	if !errors.As(error(err), &derr) {
		t.Fatal("expected errors.As to match *wgtypes.DeviceError")
	}
	if derr.Errno != 42 {
		t.Fatalf("unexpected errno: got %d, want 42", derr.Errno)
	}
	if err.Error() != "wguser: errno=42" {
		t.Fatalf("unexpected error message: %q", err.Error())
	}

	// A device error must not be confused with an end-of-stream condition.
	if errors.Is(err, io.EOF) {
		t.Fatal("DeviceError must not match io.EOF")
	}
}
