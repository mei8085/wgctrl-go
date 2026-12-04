// Package wgtelemetry is an opt-in, loss-aware diagnostic presentation layer
// for WireGuard telemetry aggregated from different backends.
//
// It sits on top of package wgtypes and does not modify the stable wgtypes API
// or any backend parser. Existing callers can continue to use
// wgtypes.Device and wgtypes.Peer exactly as before; new monitoring code can
// wrap a wgtypes.Device with DeviceReport and render counters and handshake
// times with explicit wide/unknown status instead of printing the legacy
// signed int64 counter fields or the zero time.Time directly.
//
// The boundary semantics this package encodes are documented in
// wireguard-telemetry-evidence.md at the repository root.
package wgtelemetry

import (
	"fmt"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Severity classifies a diagnostic finding.
type Severity int

const (
	// SeverityInfo is an informational observation.
	SeverityInfo Severity = iota
	// SeverityLimitation marks a loss caused by the common wgtypes type
	// (signed int64 counters, zero time.Time sentinel) rather than by a
	// parser bug.
	SeverityLimitation
	// SeverityDefect marks an implementation defect in a backend parser or
	// conversion (e.g. a predicate that drops a valid timestamp).
	SeverityDefect
)

// String returns the stable, machine-readable severity name.
func (s Severity) String() string {
	switch s {
	case SeverityInfo:
		return "info"
	case SeverityLimitation:
		return "interface-limitation"
	case SeverityDefect:
		return "implementation-defect"
	default:
		return "unknown"
	}
}

// MarshalJSON encodes the severity as its stable string name.
func (s Severity) MarshalJSON() ([]byte, error) {
	return []byte(`"` + s.String() + `"`), nil
}

// Finding is a single telemetry integrity observation attached to a peer.
type Finding struct {
	// Severity is the classification of the observation.
	Severity Severity `json:"severity"`

	// Code is a stable machine-readable identifier.
	Code string `json:"code"`

	// Backend is the producing device type's stable name.
	Backend string `json:"backend"`

	// Peer is the peer's base64 public key.
	Peer string `json:"peer"`

	// Field is the telemetry field involved (e.g. "rx_bytes").
	Field string `json:"field"`

	// Detail is a human-readable explanation with the concrete boundary
	// values observed.
	Detail string `json:"detail"`
}

// String renders a one-line diagnostic finding.
func (f Finding) String() string {
	return fmt.Sprintf("[%s] %s/%s %s: %s", f.Severity, f.Backend, f.Peer, f.Field, f.Detail)
}

// Counter is a loss-aware view of one WireGuard byte counter.
//
// Every supported backend carries counters as unsigned 64-bit values on the
// wire / in the kernel ABI (Linux NLA_U64, FreeBSD nv number uint64, OpenBSD
// uint64_t in wg_peer_io, Windows uint64 in the ioctl Peer struct, and the
// userspace UAPI decimal output of atomic.Uint64). The common wgtypes.Peer
// fields are signed int64, and the binary backends convert with a direct
// int64(uint64) reinterpretation. Because that conversion is a bijective bit
// pattern, CounterFromLegacy recovers the exact backend value.
type Counter struct {
	// Value is the exact unsigned 64-bit counter value. This is the value
	// that must be plotted, aggregated and compared across backends.
	Value uint64

	// Legacy is the value exposed by wgtypes.Peer.ReceiveBytes /
	// TransmitBytes. For Value >= 1<<63 it is the two's-complement
	// reinterpretation and is negative; it is not a negative byte count.
	Legacy int64

	// Wide reports that Value is outside the signed int64 range
	// [0, 2^63-1].
	Wide bool
}

// CounterFromLegacy reconstructs the backend unsigned counter from the
// legacy signed int64 field produced by a wgctrl parser.
func CounterFromLegacy(legacy int64) Counter {
	value := uint64(legacy) // inverse of parsers' int64(uint64) cast
	return Counter{
		Value:  value,
		Legacy: legacy,
		Wide:   value >= 1<<63,
	}
}

// String renders the counter for a human-facing diagnostic view. A wide
// counter always leads with the exact unsigned value and explicitly calls
// out the legacy negative reinterpretation.
func (c Counter) String() string {
	if c.Wide {
		return fmt.Sprintf("%d B (uint64 wide; legacy int64=%d is a bit reinterpretation, not negative traffic)",
			c.Value, c.Legacy)
	}
	return fmt.Sprintf("%d B", c.Value)
}

// HandshakeState describes how a LastHandshakeTime value should be
// interpreted.
type HandshakeState int

const (
	// HandshakeAbsent means the common type carries the zero time.Time
	// sentinel, whose wgtypes contract is "no handshake has taken place".
	HandshakeAbsent HandshakeState = iota

	// HandshakeValid means a concrete non-zero timestamp is available.
	HandshakeValid
)

// Handshake is a backend-aware view of wgtypes.Peer.LastHandshakeTime.
type Handshake struct {
	// Time is the handshake instant; meaningful only when State ==
	// HandshakeValid.
	Time time.Time

	// State classifies the time representation.
	State HandshakeState

	// Backend identifies the producing backend.
	Backend wgtypes.DeviceType

	// WholeSecondCollapsePossible is true when the backend's current parser
	// accepts a handshake only if both seconds and nanoseconds are strictly
	// positive (internal/wguser/parse.go and internal/wgopenbsd/
	// client_openbsd.go use sec>0 && nsec>0). A real handshake landing on
	// a whole second has nsec == 0 and is converted to the zero time, so
	// the converted struct alone cannot distinguish "never" from "collapsed
	// whole-second handshake".
	WholeSecondCollapsePossible bool
}

// HandshakeFromPeer builds the backend-aware handshake view from a device
// type and a parsed peer.
func HandshakeFromPeer(backend wgtypes.DeviceType, peer wgtypes.Peer) Handshake {
	h := Handshake{Backend: backend}
	if !peer.LastHandshakeTime.IsZero() {
		h.State = HandshakeValid
		h.Time = peer.LastHandshakeTime
		return h
	}

	h.State = HandshakeAbsent
	// The userspace text parser and the OpenBSD struct parser share the
	// stricter && predicate. Linux (|| predicate, with an explicit
	// zero-nanosecond test) and FreeBSD (only 0,0 means zero) do not have
	// this collapse. Windows guards on the FILETIME value != 0 and converts
	// the full timestamp.
	h.WholeSecondCollapsePossible = backend == wgtypes.Userspace ||
		backend == wgtypes.OpenBSDKernel
	return h
}

// Label renders a safe, human-readable handshake description. It never
// renders the zero time as a wall-clock year-1 timestamp and never
// substitutes time.Now.
func (h Handshake) Label(now time.Time) string {
	switch h.State {
	case HandshakeValid:
		return fmt.Sprintf("%s (age %s)",
			h.Time.UTC().Format("2006-01-02 15:04:05.000000000 UTC"),
			FormatAge(now.Sub(h.Time)))
	default:
		if h.WholeSecondCollapsePossible {
			return "no handshake reported (zero time; this backend parser may also have collapsed a whole-second handshake)"
		}
		return "no handshake"
	}
}

// FormatAge formats a duration as a compact, sign-safe age. Negative
// durations (clock skew or far-future timestamps) are marked rather than
// rendered as a negative age.
func FormatAge(d time.Duration) string {
	if d < 0 {
		return "in the future (clock skew or out-of-range timestamp)"
	}
	if d < time.Second {
		return d.String()
	}
	days := int64(d / (24 * time.Hour))
	rest := d % (24 * time.Hour)
	if days > 0 {
		return fmt.Sprintf("%dd %s", days, rest.Round(time.Second).String())
	}
	return rest.Round(time.Second).String()
}

// PeerReport is the complete diagnostic view of one peer.
type PeerReport struct {
	// Backend is the producing device type.
	Backend wgtypes.DeviceType `json:"backend"`

	// PublicKey is the peer's base64 public key.
	PublicKey string `json:"public_key"`

	// Rx and Tx are the loss-aware counter views.
	Rx Counter `json:"rx"`
	Tx Counter `json:"tx"`

	// Handshake is the backend-aware handshake view.
	Handshake Handshake `json:"handshake"`

	// Findings lists integrity observations for this peer.
	Findings []Finding `json:"findings"`
}

// PeerTelemetry is a JSON-friendly DTO for monitoring views. The pointers
// and explicit status strings make "unknown / absent / valid" explicit so
// consumers never infer negative traffic or a just-completed handshake from
// a sentinel or a reinterpreted integer.
type PeerTelemetry struct {
	Backend        string     `json:"backend"`
	PublicKey      string     `json:"public_key"`
	RxBytes        uint64     `json:"rx_bytes_u64"`
	TxBytes        uint64     `json:"tx_bytes_u64"`
	RxWide         bool       `json:"rx_counter_wide_int64"`
	TxWide         bool       `json:"tx_counter_wide_int64"`
	LegacyRxBytes  int64      `json:"rx_bytes_int64_legacy"`
	LegacyTxBytes  int64      `json:"tx_bytes_int64_legacy"`
	LastHandshake  *time.Time `json:"last_handshake_rfc3339,omitempty"`
	HandshakeState string     `json:"handshake_state"`
	Findings       []Finding  `json:"findings,omitempty"`
}

// Telemetry projects the report into the monitoring DTO.
func (r PeerReport) Telemetry() PeerTelemetry {
	t := PeerTelemetry{
		Backend:       r.Backend.String(),
		PublicKey:     r.PublicKey,
		RxBytes:       r.Rx.Value,
		TxBytes:       r.Tx.Value,
		RxWide:        r.Rx.Wide,
		TxWide:        r.Tx.Wide,
		LegacyRxBytes: r.Rx.Legacy,
		LegacyTxBytes: r.Tx.Legacy,
		HandshakeState: map[HandshakeState]string{
			HandshakeValid:  "valid",
			HandshakeAbsent: "absent_zero_sentinel",
		}[r.Handshake.State],
		Findings: r.Findings,
	}
	if r.Handshake.State == HandshakeValid {
		ts := r.Handshake.Time.UTC()
		t.LastHandshake = &ts
	}
	if r.Handshake.WholeSecondCollapsePossible {
		t.HandshakeState = "absent_zero_sentinel_collapse_risk"
	}
	return t
}

// NewPeerReport builds a diagnostic report for one peer of d.
func NewPeerReport(d *wgtypes.Device, p wgtypes.Peer) PeerReport {
	r := PeerReport{
		Backend:   d.Type,
		PublicKey: p.PublicKey.String(),
		Rx:        CounterFromLegacy(p.ReceiveBytes),
		Tx:        CounterFromLegacy(p.TransmitBytes),
		Handshake: HandshakeFromPeer(d.Type, p),
	}

	if r.Rx.Wide {
		r.Findings = append(r.Findings, Finding{
			Severity: SeverityLimitation,
			Code:     "counter-uint64-beyond-int64-rx",
			Backend:  d.Type.String(),
			Peer:     r.PublicKey,
			Field:    "rx_bytes",
			Detail: fmt.Sprintf(
				"backend counter is %d (>= 2^63); wgtypes.Peer.ReceiveBytes carries the int64 reinterpretation %d. Use Counter.Value / rx_bytes_u64; the legacy field is not a negative byte count.",
				r.Rx.Value, r.Rx.Legacy),
		})
	}
	if r.Tx.Wide {
		r.Findings = append(r.Findings, Finding{
			Severity: SeverityLimitation,
			Code:     "counter-uint64-beyond-int64-tx",
			Backend:  d.Type.String(),
			Peer:     r.PublicKey,
			Field:    "tx_bytes",
			Detail: fmt.Sprintf(
				"backend counter is %d (>= 2^63); wgtypes.Peer.TransmitBytes carries the int64 reinterpretation %d. Use Counter.Value / tx_bytes_u64; the legacy field is not a negative byte count.",
				r.Tx.Value, r.Tx.Legacy),
		})
	}
	if r.Handshake.State == HandshakeAbsent && r.Handshake.WholeSecondCollapsePossible {
		r.Findings = append(r.Findings, Finding{
			Severity: SeverityDefect,
			Code:     "handshake-whole-second-nsec-zero-collapsed",
			Backend:  d.Type.String(),
			Peer:     r.PublicKey,
			Field:    "last_handshake_time",
			Detail:   "parser requires sec>0 && nsec>0; a handshake at a whole-second boundary (nsec=0) is converted to the zero time.Time and is indistinguishable from 'no handshake' in the common type.",
		})
	}

	return r
}

// DeviceReport builds peer reports for every peer of d.
func DeviceReport(d *wgtypes.Device) []PeerReport {
	reports := make([]PeerReport, 0, len(d.Peers))
	for _, p := range d.Peers {
		reports = append(reports, NewPeerReport(d, p))
	}
	return reports
}

// RenderPeerLine renders the safe unified-view line for one peer. It is the
// compatibility-preserving replacement for the counter/time formatting in
// cmd/wgctrl's printPeer and in a monitoring dashboard's row renderer.
func RenderPeerLine(r PeerReport, now time.Time) string {
	return fmt.Sprintf("peer: %s (%s)\n  rx: %s\n  tx: %s\n  handshake: %s\n",
		r.PublicKey, r.Backend, r.Rx.String(), r.Tx.String(), r.Handshake.Label(now))
}

// RenderDevice renders a complete diagnostic view of a device and its peers,
// including all findings. Unknown or distorted material is reported as a
// finding rather than silently rendered as valid telemetry.
func RenderDevice(d *wgtypes.Device, now time.Time) string {
	var b []byte
	b = append(b, fmt.Sprintf("interface: %s (%s)\n", d.Name, d.Type)...)
	for _, r := range DeviceReport(d) {
		b = append(b, RenderPeerLine(r, now)...)
		for _, f := range r.Findings {
			b = append(b, "  DIAG "+f.String()+"\n"...)
		}
	}
	return string(b)
}
