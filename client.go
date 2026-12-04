package wgctrl

import (
	"errors"
	"os"

	"golang.zx2c4.com/wireguard/wgctrl/internal/wgerr"
	"golang.zx2c4.com/wireguard/wgctrl/internal/wginternal"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Expose an identical interface to the underlying packages.
var _ wginternal.Client = &Client{}

// A Client provides access to WireGuard device information.
type Client struct {
	// Seamlessly use different wginternal.Client implementations to provide an
	// interface similar to wg(8).
	cs []wginternal.Client
}

// New creates a new Client.
func New() (*Client, error) {
	cs, err := newClients()
	if err != nil {
		return nil, err
	}

	return &Client{
		cs: cs,
	}, nil
}

// Close releases resources used by a Client.
func (c *Client) Close() error {
	for _, wgc := range c.cs {
		if err := wgc.Close(); err != nil {
			return err
		}
	}

	return nil
}

// Devices retrieves all WireGuard devices on this system.
func (c *Client) Devices() ([]*wgtypes.Device, error) {
	var out []*wgtypes.Device
	for _, wgc := range c.cs {
		devs, err := wgc.Devices()
		if err != nil {
			return nil, err
		}

		out = append(out, devs...)
	}

	return out, nil
}

// Device retrieves a WireGuard device by its interface name.
//
// If the device specified by name does not exist or is not a WireGuard device,
// an error is returned which can be checked using `errors.Is(err, os.ErrNotExist)`.
// The returned error also carries the stable wgtypes.ErrorKindDeviceNotFound
// identity (use errors.As to inspect the *wgtypes.Error and its preserved
// protocol cause).
func (c *Client) Device(name string) (*wgtypes.Device, error) {
	var notExistErr error
	for _, wgc := range c.cs {
		d, err := wgc.Device(name)
		switch {
		case err == nil:
			return d, nil
		case errors.Is(err, os.ErrNotExist):
			// Retain the most specific not-exist cause so the terminal
			// identity can still expose the protocol reason (e.g. ENODEV).
			notExistErr = pickNotExistCause(notExistErr, err)
			continue
		default:
			return nil, err
		}
	}

	return nil, c.notExistError(wgerr.OpGetDevice, name, notExistErr)
}

// ConfigureDevice configures a WireGuard device by its interface name.
//
// Because the zero value of some Go types may be significant to WireGuard for
// Config fields, only fields which are not nil will be applied when
// configuring a device.
//
// If the device specified by name does not exist or is not a WireGuard device,
// an error is returned which can be checked using `errors.Is(err, os.ErrNotExist)`.
// The returned error also carries the stable wgtypes.ErrorKindDeviceNotFound
// identity (use errors.As to inspect the *wgtypes.Error and its preserved
// protocol cause).
//
// Refusals due to insufficient permissions or rejected parameters are returned
// verbatim from the backing transport as a *wgtypes.Error with
// wgtypes.ErrorKindPermissionDenied or wgtypes.ErrorKindInvalidConfig,
// respectively; their wrapped protocol causes remain queryable.
func (c *Client) ConfigureDevice(name string, cfg wgtypes.Config) error {
	var notExistErr error
	for _, wgc := range c.cs {
		err := wgc.ConfigureDevice(name, cfg)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, os.ErrNotExist):
			// Retain the most specific not-exist cause so the terminal
			// identity can still expose the protocol reason (e.g. ENODEV).
			notExistErr = pickNotExistCause(notExistErr, err)
			continue
		default:
			return err
		}
	}

	return c.notExistError(wgerr.OpConfigureDevice, name, notExistErr)
}

// pickNotExistCause keeps the richer of two device-not-found error causes:
// an error whose chain carries a numeric protocol errno (for example a kernel
// ENODEV reply) is preferred over a bare os.ErrNotExist sentinel.
func pickNotExistCause(prev, next error) error {
	if prev == nil {
		return next
	}
	if _, prevHasErrno := wgerr.ErrnoOf(prev); prevHasErrno {
		return prev
	}
	if _, nextHasErrno := wgerr.ErrnoOf(next); nextHasErrno {
		return next
	}
	return prev
}

// notExistError builds the terminal device-not-found error after every
// backing client reported the device as absent. When a concrete cause was
// observed it is preserved so callers can query the underlying protocol
// identity; otherwise the standard os.ErrNotExist sentinel is used.
func (c *Client) notExistError(op, name string, cause error) error {
	if cause == nil {
		return os.ErrNotExist
	}

	return &wgtypes.Error{
		Kind:   wgtypes.ErrorKindDeviceNotFound,
		Op:     op,
		Device: name,
		Cause:  cause,
	}
}
