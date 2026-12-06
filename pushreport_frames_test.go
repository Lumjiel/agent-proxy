package main

import (
	"bytes"
	"io"
	"testing"
)

// The byte streams below were captured live on 2026-12-06 from
// git-http-backend (git 2.34.1) behind the relay: the whole status report
// arrives inside ONE side-band frame as an inner pkt-line stream.

type nopCloser struct{ io.Reader }

func (nopCloser) Close() error { return nil }

func report(t *testing.T, raw []byte) *pushReport {
	t.Helper()
	p := newPushReport(nopCloser{bytes.NewReader(raw)})
	if _, err := io.Copy(io.Discard, p); err != nil {
		t.Fatalf("read: %v", err)
	}
	return p
}

func pkt(payload string) string {
	n := len(payload) + 4
	const hex = "0123456789abcdef"
	return string([]byte{hex[(n>>12)&0xf], hex[(n>>8)&0xf], hex[(n>>4)&0xf], hex[n&0xf]}) + payload
}

// accepted push, single side-band frame carrying the inner stream
// (captured: 002e 01 "000eunpack ok\n0017ok refs/heads/main\n0000" 0000)
var acceptedOneFrame = []byte("002e\x01" + "000eunpack ok\n" + "0017ok refs/heads/main\n" + "0000" + "0000")

// refused push: band-2 progress lines first, then the report in one frame
var refusedOneFrame = []byte("0029\x02branch is protected by the platform\n" +
	"0039\x02error: hook declined to update refs/heads/protected\n" +
	"0041\x01" + "000eunpack ok\n" + "002ang refs/heads/protected hook declined\n" + "0000" + "0000")

func TestVerdictFromOneSidebandFrameCarryingTheWholeReport(t *testing.T) {
	p := report(t, acceptedOneFrame)
	state, reason, known := p.verdict("refs/heads/main")
	if !known || state != "ok" || reason != "" {
		t.Fatalf("accepted push not recognised: state=%q reason=%q known=%v", state, reason, known)
	}
	if p.unpack != "ok" {
		t.Fatalf("unpack = %q, want ok", p.unpack)
	}
}

func TestRefusedPushInOneSidebandFrameIsReportedAsRefused(t *testing.T) {
	p := report(t, refusedOneFrame)
	state, reason, known := p.verdict("refs/heads/protected")
	if !known || state != "ng" {
		t.Fatalf("refused push not recognised: state=%q reason=%q known=%v", state, reason, known)
	}
	if reason != "hook declined" {
		t.Fatalf("reason = %q, want %q", reason, "hook declined")
	}
	if p.verdictCount() != 1 {
		t.Fatalf("verdictCount = %d, want 1", p.verdictCount())
	}
}

// The shapes the parser already handled must keep working.
func TestFlatAndPerLineReportsStillParse(t *testing.T) {
	flat := []byte(pkt("unpack ok\n") + pkt("ok refs/heads/main\n") + "0000")
	if p := report(t, flat); func() string { s, _, _ := p.verdict("refs/heads/main"); return s }() != "ok" {
		t.Fatal("flat report lost")
	}
	perLine := []byte(pkt("\x01unpack ok\n") + pkt("\x01ok refs/heads/main\n") + "0000")
	p := report(t, perLine)
	if s, _, known := p.verdict("refs/heads/main"); !known || s != "ok" {
		t.Fatalf("per-line sideband report lost: %q known=%v", s, known)
	}
}

// A frame boundary in the middle of an inner pkt-line must not lose verdicts.
func TestInnerStreamSplitAcrossFrames(t *testing.T) {
	inner := "000eunpack ok\n" + "0017ok refs/heads/main\n"
	raw := []byte(pkt("\x01"+inner[:10]) + pkt("\x01"+inner[10:]) + "0000")
	p := report(t, raw)
	if s, _, known := p.verdict("refs/heads/main"); !known || s != "ok" {
		t.Fatalf("split inner stream lost: state=%q known=%v", s, known)
	}
}

// A band-1 payload that looks like a stream but is not one must end the
// parsing honestly (verdict unknown) and never touch the bytes.
func TestMalformedInnerStreamGivesUpWithoutTouchingBytes(t *testing.T) {
	raw := []byte(pkt("\x01"+"00zznot a pkt stream") + "0000")
	p := newPushReport(nopCloser{bytes.NewReader(raw)})
	got, err := io.ReadAll(p)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("bytes were altered:\n got %q\nwant %q", got, raw)
	}
	if _, _, known := p.verdict("refs/heads/main"); known {
		t.Fatal("a malformed stream must not produce a verdict")
	}
}
