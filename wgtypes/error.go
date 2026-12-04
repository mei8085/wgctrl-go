package wgtypes

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrorKind is the stable, string-independent identity of a WireGuard
// control-plane operation failure.
//
// When a tunnel configuration is refused, callers need to distinguish at
// least three situations which require different reactions: the caller lacks
// privileges, the target device does not exist, or the device rejected the
// supplied parameters. Error text is not a stable identity: messages may be
// reworded, localized, or wrapped by intermediate layers. Code should switch
// on the Kind of an *Error retrieved with errors.As, or use errors.Is with
// one of the Err* sentinels below.
type ErrorKind int

// Stable error identities produced by the WireGuard control interface.
const (
	// ErrorKindUnknown is used when a failure cannot be mapped to one of the
	// known protocol identities. The wrapped Cause is still preserved and
	// queryable with errors.Is and errors.As.
	ErrorKindUnknown ErrorKind = iota

	// ErrorKindPermissionDenied indicates that the caller is not permitted
	// to perform the operation.
	//
	// Kernel replies carry EPERM/EACCES from generic netlink; userspace
	// replies carry the matching UAPI errno, and failures to connect to a
	// userspace control socket are classified the same way.
	ErrorKindPermissionDenied

	// ErrorKindDeviceNotFound indicates that the named interface does not
	// exist, is not a WireGuard device, or its userspace control socket is
	// absent.
	//
	// This identity also satisfies errors.Is(err, os.ErrNotExist), preserving
	// the long-standing Client contract.
	ErrorKindDeviceNotFound

	// ErrorKindInvalidConfig indicates that the device understood the request
	// but refused one or more configuration parameters (for example a
	// malformed key, port, endpoint, or allowed IP), as reported by the
	// kernel or userspace protocol errno.
	ErrorKindInvalidConfig
)

// String returns a concise, human-readable name for the kind. It is intended
// for logs and diagnostics only; identity decisions must use the ErrorKind
// value or the Err* sentinels, never this string.
func (k ErrorKind) String() string {
	switch k {
	case ErrorKindPermissionDenied:
		return "permission denied"
	case ErrorKindDeviceNotFound:
		return "device not found"
	case ErrorKindInvalidConfig:
		return "invalid configuration"
	case ErrorKindUnknown:
		fallthrough
	default:
		return "unknown WireGuard control error"
	}
}

// Sentinel identities for errors returned by the control interface. These
// are stable values suitable for errors.Is; their messages are not part of
// the identity contract.
var (
	// ErrPermissionDenied matches an *Error with Kind ErrorKindPermissionDenied.
	ErrPermissionDenied = errors.New("wgtypes: WireGuard control operation denied due to insufficient permissions")

	// ErrDeviceNotFound matches an *Error with Kind ErrorKindDeviceNotFound.
	ErrDeviceNotFound = errors.New("wgtypes: WireGuard device not found")

	// ErrInvalidConfig matches an *Error with Kind ErrorKindInvalidConfig.
	ErrInvalidConfig = errors.New("wgtypes: WireGuard configuration rejected because a parameter is not accepted")
)

// Error is the typed error returned by the public WireGuard control interface
// when a kernel or userspace control operation is refused.
//
// An Error never replaces the underlying protocol cause: Cause preserves the
// original error chain (such as a *netlink.OpError wrapping a syscall.Errno,
// or a syscall.Errno decoded from a userspace UAPI "errno=" reply), so
// callers can still query the precise protocol reason with errors.Is and
// errors.As. Error values may themselves be wrapped by callers without losing
// any of this identity.
type Error struct {
	// Kind is the stable, cross-transport identity of the failure.
	Kind ErrorKind

	// Op identifies the control operation that failed, for example
	// "configure device" or "get device". It is informational and is not
	// used for identity classification.
	Op string

	// Device is the interface name the operation targeted, when known. It
	// is informational and is not used for identity classification.
	Device string

	// Cause is the underlying protocol or transport error. It is preserved
	// through Unwrap so the precise reason (protocol errno, netlink error,
	// dial failure, ...) remains queryable.
	Cause error
}

// Error implements error.
func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString("wgctrl: ")
	b.WriteString(e.Kind.String())

	if e.Op != "" {
		fmt.Fprintf(&b, " (op=%s", e.Op)
		if e.Device != "" {
			fmt.Fprintf(&b, ", device=%q", e.Device)
		}
		b.WriteByte(')')
	} else if e.Device != "" {
		fmt.Fprintf(&b, " (device=%q)", e.Device)
	}

	if e.Cause != nil {
		fmt.Fprintf(&b, ": %v", e.Cause)
	}

	return b.String()
}

// Unwrap returns the preserved underlying cause so that errors.Is and
// errors.As can reach protocol-level errors such as syscall.Errno or
// *netlink.OpError.
func (e *Error) Unwrap() error { return e.Cause }

// Is allows an *Error to match the public kind sentinels and the standard
// os.ErrPermission / os.ErrNotExist predicates. In particular, it preserves
// the documented Client contract that a missing device can be checked with
// errors.Is(err, os.ErrNotExist) even though the error now carries a richer
// typed identity.
func (e *Error) Is(target error) bool {
	switch target {
	case ErrPermissionDenied:
		return e.Kind == ErrorKindPermissionDenied
	case ErrDeviceNotFound:
		return e.Kind == ErrorKindDeviceNotFound
	case ErrInvalidConfig:
		return e.Kind == ErrorKindInvalidConfig
	case os.ErrPermission:
		return e.Kind == ErrorKindPermissionDenied
	case os.ErrNotExist:
		return e.Kind == ErrorKindDeviceNotFound
	default:
		return false
	}
}
