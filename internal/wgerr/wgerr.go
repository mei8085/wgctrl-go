// Package wgerr maps WireGuard control-plane protocol failures onto the
// stable public error identities defined in package wgtypes.
//
// Both supported control transports report failures using the numeric errno
// space from errno.h:
//
//   - the Linux kernel WireGuard interface reports netlink error messages
//     whose code is a raw syscall.Errno;
//   - the cross-platform userspace UAPI text protocol replies with
//     "errno=<n>", where <n> matches errno.h.
//
// Classification is therefore based on the numeric protocol identity, never
// on error string wording. The original error chain is always preserved as
// the Cause of the returned *wgtypes.Error so callers can query the precise
// reason with errors.Is and errors.As.
package wgerr

import (
	"errors"
	"syscall"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Operation labels attached to typed errors. They are informational only;
// identity decisions must use wgtypes.Error.Kind or the wgtypes.Err*
// sentinels.
const (
	OpGetDevice       = "get device"
	OpConfigureDevice = "configure device"
)

// Protocol errno numbers from errno.h used by the WireGuard control protocols.
// They are the canonical identity values; platform-specific syscall constants
// on the Linux build have these same numeric values.
const (
	errnoEPERM   = 1  // EPERM: operation not permitted
	errnoENOENT  = 2  // ENOENT: no such file or directory
	errnoEACCES  = 13 // EACCES: permission denied
	errnoEINVAL  = 22 // EINVAL: invalid argument
	errnoERANGE  = 34 // ERANGE: result out of range
	errnoENODEV  = 19 // ENODEV: no such device
	errnoENOTSUP = 95 // ENOTSUP: operation not supported
)

// KindForErrno maps a protocol errno number to its stable public identity.
// Unknown errno values map to wgtypes.ErrorKindUnknown rather than being
// collapsed into one of the known categories or treated as success.
func KindForErrno(errno int) wgtypes.ErrorKind {
	switch errno {
	case errnoEPERM, errnoEACCES:
		return wgtypes.ErrorKindPermissionDenied
	case errnoENOENT, errnoENODEV, errnoENOTSUP:
		return wgtypes.ErrorKindDeviceNotFound
	case errnoEINVAL, errnoERANGE:
		return wgtypes.ErrorKindInvalidConfig
	default:
		return wgtypes.ErrorKindUnknown
	}
}

// ErrnoOf extracts the raw protocol errno from an error chain, if the chain
// contains a syscall.Errno (for example a decoded netlink error message or
// a dial failure).
func ErrnoOf(err error) (int, bool) {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return int(errno), true
	}

	return 0, false
}

// NewFromErrno builds a public typed error for a protocol errno number. The
// numeric errno is retained as a syscall.Errno cause so the precise protocol
// reason remains queryable.
func NewFromErrno(errno int, op, device string) error {
	return &wgtypes.Error{
		Kind:   KindForErrno(errno),
		Op:     op,
		Device: device,
		Cause:  syscall.Errno(errno),
	}
}

// Wrap classifies an arbitrary protocol or transport error chain and
// attaches the stable public identity.
//
// If the chain carries a syscall.Errno, its numeric value determines the Kind;
// otherwise the error is classified as wgtypes.ErrorKindUnknown. The original
// chain is preserved unchanged as Cause, including any intermediate wrappers
// such as *netlink.OpError. Wrap returns nil when err is nil.
func Wrap(err error, op, device string) error {
	if err == nil {
		return nil
	}

	kind := wgtypes.ErrorKindUnknown
	if errno, ok := ErrnoOf(err); ok {
		kind = KindForErrno(errno)
	}

	return &wgtypes.Error{
		Kind:   kind,
		Op:     op,
		Device: device,
		Cause:  err,
	}
}
