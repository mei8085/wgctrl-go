package wgtelemetry

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func testKey(b byte) wgtypes.Key {
	var k wgtypes.Key
	for i := range k {
		k[i] = b
	}
	return k
}

func TestCounterFromLegacyBoundaries(t *testing.T) {
	tests := []struct {
		name       string
		legacy     int64
		wantValue  uint64
		wantWide   bool
		wantString string
	}{
		{name: "zero", legacy: 0, wantValue: 0, wantWide: false, wantString: "0 B"},
		{name: "small", legacy: 12345678901, wantValue: 12345678901, wantWide: false, wantString: "12345678901 B"},
		{name: "max-int64", legacy: math.MaxInt64, wantValue: math.MaxInt64, wantWide: false, wantString: "9223372036854775807 B"},
		{name: "2^63-reinterpreted-as-min-int64", legacy: math.MinInt64, wantValue: 1 << 63, wantWide: true},
		{name: "max-uint64-reinterpreted-as-minus-one", legacy: -1, wantValue: math.MaxUint64, wantWide: true},
		{name: "minus-two", legacy: -2, wantValue: math.MaxUint64 - 1, wantWide: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := CounterFromLegacy(tt.legacy)
			if c.Value != tt.wantValue {
				t.Fatalf("Value = %d, want %d", c.Value, tt.wantValue)
			}
			if c.Wide != tt.wantWide {
				t.Fatalf("Wide = %v, want %v", c.Wide, tt.wantWide)
			}
			if tt.wantString != "" && c.String() != tt.wantString {
				t.Fatalf("String() = %q, want %q", c.String(), tt.wantString)
			}
			if tt.wantWide {
				s := c.String()
				if !strings.Contains(s, "not negative traffic") {
					t.Fatalf("wide counter label must explain reinterpretation, got %q", s)
				}
				if !strings.Contains(s, "18446744073709551615") && tt.wantValue == math.MaxUint64 {
					t.Fatalf("wide counter label must lead with exact unsigned value, got %q", s)
				}
			}
		})
	}
}

func TestHandshakeFromPeerSemantics(t *testing.T) {
	wholeSecond := time.Unix(1700000000, 0).UTC()
	ordinary := time.Unix(1700000000, 123456789).UTC()
	now := time.Date(2026, 12, 4, 17, 0, 0, 0, time.UTC)

	tests := []struct {
		name             string
		backend          wgtypes.DeviceType
		hs               time.Time
		wantState        HandshakeState
		wantCollapseRisk bool
		wantLabelSubstr  string
	}{
		{
			name: "linux-zero-is-never", backend: wgtypes.LinuxKernel, hs: time.Time{},
			wantState: HandshakeAbsent, wantCollapseRisk: false, wantLabelSubstr: "no handshake",
		},
		{
			name: "freebsd-zero-is-never", backend: wgtypes.FreeBSDKernel, hs: time.Time{},
			wantState: HandshakeAbsent, wantCollapseRisk: false, wantLabelSubstr: "no handshake",
		},
		{
			name: "windows-zero-is-never", backend: wgtypes.WindowsKernel, hs: time.Time{},
			wantState: HandshakeAbsent, wantCollapseRisk: false, wantLabelSubstr: "no handshake",
		},
		{
			name: "userspace-zero-carries-collapse-risk", backend: wgtypes.Userspace, hs: time.Time{},
			wantState: HandshakeAbsent, wantCollapseRisk: true, wantLabelSubstr: "whole-second",
		},
		{
			name: "openbsd-zero-carries-collapse-risk", backend: wgtypes.OpenBSDKernel, hs: time.Time{},
			wantState: HandshakeAbsent, wantCollapseRisk: true, wantLabelSubstr: "whole-second",
		},
		{
			name: "linux-whole-second-valid", backend: wgtypes.LinuxKernel, hs: wholeSecond,
			wantState: HandshakeValid, wantCollapseRisk: false, wantLabelSubstr: "2023-11-14 22:13:20",
		},
		{
			name: "ordinary-handshake", backend: wgtypes.Userspace, hs: ordinary,
			wantState: HandshakeValid, wantCollapseRisk: false, wantLabelSubstr: "2023-11-14 22:13:20.123456789",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := HandshakeFromPeer(tt.backend, wgtypes.Peer{LastHandshakeTime: tt.hs})
			if h.State != tt.wantState {
				t.Fatalf("State = %v, want %v", h.State, tt.wantState)
			}
			if h.WholeSecondCollapsePossible != tt.wantCollapseRisk {
				t.Fatalf("WholeSecondCollapsePossible = %v, want %v", h.WholeSecondCollapsePossible, tt.wantCollapseRisk)
			}
			label := h.Label(now)
			if !strings.Contains(label, tt.wantLabelSubstr) {
				t.Fatalf("Label(%v) = %q, want substring %q", now, label, tt.wantLabelSubstr)
			}
			if strings.Contains(label, "0001-01-01") {
				t.Fatalf("zero time must never be rendered as a year-1 timestamp: %q", label)
			}
		})
	}
}

func TestNewPeerReportFindingsAndDTO(t *testing.T) {
	d := &wgtypes.Device{
		Name: "wg0",
		Type: wgtypes.LinuxKernel,
		Peers: []wgtypes.Peer{
			{
				PublicKey:         testKey(0x42),
				ReceiveBytes:      -1,            // MaxUint64 reinterpreted by parse_linux.go
				TransmitBytes:     math.MinInt64, // 2^63 reinterpreted
				LastHandshakeTime: time.Unix(1733700000, 0).UTC(),
			},
			{
				PublicKey:     testKey(0x07),
				ReceiveBytes:  42,
				TransmitBytes: 7,
			},
		},
	}
	// A userspace device whose zero-time peer represents the nsec==0
	// collapse ambiguity (or a genuine never-handshake).
	ud := &wgtypes.Device{Name: "wg-user", Type: wgtypes.Userspace, Peers: []wgtypes.Peer{
		{PublicKey: testKey(0x09)},
	}}

	reports := DeviceReport(d)
	if len(reports) != 2 {
		t.Fatalf("expected 2 reports for linux device, got %d", len(reports))
	}
	r0 := reports[0]
	if r0.Rx.Value != math.MaxUint64 || !r0.Rx.Wide {
		t.Fatalf("rx recovery wrong: %+v", r0.Rx)
	}
	if r0.Tx.Value != 1<<63 || !r0.Tx.Wide {
		t.Fatalf("tx recovery wrong: %+v", r0.Tx)
	}
	var codes []string
	for _, f := range r0.Findings {
		codes = append(codes, f.Code)
		if f.Severity != SeverityLimitation {
			t.Fatalf("wide counter finding should be interface-limitation, got %s", f.Severity)
		}
	}
	if len(codes) != 2 {
		t.Fatalf("expected 2 wide-counter findings, got %v", codes)
	}
	if r0.Handshake.State != HandshakeValid {
		t.Fatalf("expected valid handshake, got %v", r0.Handshake.State)
	}
	if tele := r0.Telemetry(); tele.LastHandshake == nil || !tele.LastHandshake.Equal(time.Unix(1733700000, 0).UTC()) {
		t.Fatalf("telemetry handshake pointer wrong: %+v", tele.LastHandshake)
	}

	// The ordinary peer has no findings and a nil handshake in the DTO.
	r1 := reports[1]
	if len(r1.Findings) != 0 {
		t.Fatalf("ordinary peer should have no findings, got %+v", r1.Findings)
	}
	tele1 := r1.Telemetry()
	if tele1.LastHandshake != nil || tele1.HandshakeState != "absent_zero_sentinel" {
		t.Fatalf("expected absent handshake DTO, got %+v", tele1)
	}

	// Userspace zero peer yields the implementation-defect finding and the
	// collapse-risk state in the DTO.
	ur := DeviceReport(ud)[0]
	foundCollapse := false
	for _, f := range ur.Findings {
		if f.Code == "handshake-whole-second-nsec-zero-collapsed" && f.Severity == SeverityDefect {
			foundCollapse = true
		}
	}
	if !foundCollapse {
		t.Fatalf("expected collapse defect finding for userspace zero peer, got %+v", ur.Findings)
	}
	utele := ur.Telemetry()
	if utele.HandshakeState != "absent_zero_sentinel_collapse_risk" {
		t.Fatalf("unexpected handshake state: %s", utele.HandshakeState)
	}

	// JSON must encode the recovered unsigned values and explicit status.
	b, err := json.Marshal(ur.Telemetry())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["rx_bytes_u64"].(float64) != 0 { // zero counters for this peer
		t.Fatalf("unexpected json rx: %v", m["rx_bytes_u64"])
	}
	if _, ok := m["last_handshake_rfc3339"]; ok {
		t.Fatalf("absent handshake must be omitted from JSON, got %s", b)
	}
}

func TestRenderDeviceLeadsWithFacts(t *testing.T) {
	d := &wgtypes.Device{
		Name: "wg0",
		Type: wgtypes.WindowsKernel,
		Peers: []wgtypes.Peer{{
			PublicKey:         testKey(0x11),
			ReceiveBytes:      -1,
			TransmitBytes:     1234,
			LastHandshakeTime: time.Date(2024, 3, 15, 12, 0, 0, 0, time.UTC),
		}},
	}
	out := RenderDevice(d, time.Date(2024, 3, 15, 12, 1, 0, 0, time.UTC))
	for _, want := range []string{
		"interface: wg0 (Windows kernel)",
		"18446744073709551615 B",
		"legacy int64=-1",
		"2024-03-15 12:00:00.000000000 UTC",
		"1m0s",
		"[interface-limitation]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("RenderDevice output missing %q\n--- output ---\n%s", want, out)
		}
	}
}

func TestFormatAgeSignSafe(t *testing.T) {
	if got := FormatAge(-time.Hour); !strings.Contains(got, "future") {
		t.Fatalf("negative age must be marked, got %q", got)
	}
	if got := FormatAge(90 * time.Second); got != "1m30s" {
		t.Fatalf("FormatAge(90s) = %q", got)
	}
	if got := FormatAge(26*time.Hour + 5*time.Minute); !strings.Contains(got, "1d") {
		t.Fatalf("FormatAge with days = %q", got)
	}
}
