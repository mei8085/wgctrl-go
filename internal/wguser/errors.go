package wguser

import (
	"errors"
	"strconv"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// parseErrno inspects the key/value pairs of a complete protocol reply and
// returns a *wgtypes.DeviceError carrying the errno reported by the device.
//
// Unknown keys are ignored so that replies produced by devices implementing
// future, backwards-compatible protocol extensions remain supported. A reply
// that does not contain a valid errno field is malformed and produces an
// error rather than being treated as success.
func parseErrno(reply [][]byte) error {
	for _, line := range reply {
		key, value, ok := parseKV(line)
		if !ok || key != "errno" {
			continue
		}

		errno, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("wguser: invalid errno in reply: " + string(line))
		}

		if errno != 0 {
			return &wgtypes.DeviceError{Errno: errno}
		}

		return nil
	}

	return errors.New("wguser: reply is missing an errno field")
}
