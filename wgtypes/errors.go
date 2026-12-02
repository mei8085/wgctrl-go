package wgtypes

import (
	"errors"
	"strconv"
)

// ErrUpdateOnlyNotSupported is returned due to missing kernel support of
// the PeerConfig UpdateOnly flag.
var ErrUpdateOnlyNotSupported = errors.New("the UpdateOnly flag is not supported by this platform")

// DeviceError is an error returned by a userspace WireGuard device in reply to
// a configuration or device information request.
//
// The userspace WireGuard protocol reports failures as an "errno=N" key/value
// pair where N matches the error numbers defined in errno.h. Returning the
// value as a typed error allows callers to inspect the exact error number
// reported by the device instead of having to parse an error string:
//
//	var derr *wgtypes.DeviceError
//	if errors.As(err, &derr) {
//	    // The device reported errno derr.Errno.
//	}
type DeviceError struct {
	// Errno is the error number returned by the device.
	Errno int
}

// Error implements error.
func (e *DeviceError) Error() string {
	return "wguser: errno=" + strconv.Itoa(e.Errno)
}
