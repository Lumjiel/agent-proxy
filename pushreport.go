package main

import (
	"io"
	"sort"
	"strconv"
	"strings"
)

// pushReport reads git's status report while the receive-pack response
// streams through to the client, untouched.
//
// HTTP is 200 whether or not the platform took the push: a hook or a
// non-fast-forward check refusing a ref is only reported in the body.
//
//	<pkt-line: "unpack ok">      or "unpack <error>"
//	<pkt-line: "ok <ref>">       or "ng <ref> <reason>"
//	0000
//
// With the side-band-64k capability every payload starts with a band byte
// (1 report and pack data, 2 progress, 3 errors) and the same lines travel on
// band 1. A band-1 frame may carry either ONE report line or a whole pkt-line
// stream of them: git-http-backend (what Gitee runs, and what a stock
// receive-pack does) packs the entire report into a single frame, observed
// live 2026-12-06 with git 2.34:
//
//	002e 01 000e"unpack ok\n" 0017"ok refs/heads/main\n" 0000
//	0036 02"error: hook declined to update refs/heads/protected\n"
//	0041 01 000e"unpack ok\n" 002a"ng refs/heads/protected hook declined\n" 0000
//
// Both shapes are parsed; anything unexpected only stops the parsing, and the
// bytes keep flowing unchanged.
type pushReport struct {
	rc       io.ReadCloser
	pending  []byte
	started  bool
	sideband bool
	gaveUp   bool
	inner    []byte            // band-1 payload not yet parsed as an inner pkt-line stream
	innerOn  bool              // a band-1 payload looked like a pkt-line stream
	unpack   string            // "ok" or the error text
	verdicts map[string]string // ref -> "ok" or the reason it was refused
}

func newPushReport(rc io.ReadCloser) *pushReport {
	return &pushReport{rc: rc, verdicts: map[string]string{}}
}

func (p *pushReport) Read(b []byte) (int, error) {
	n, err := p.rc.Read(b)
	if n > 0 {
		p.consume(b[:n])
	}
	return n, err
}

// consume keeps a copy of what streamed past and parses every complete
// pkt-line in it.
func (p *pushReport) consume(b []byte) {
	if p.gaveUp {
		return
	}
	p.pending = append(p.pending, b...)
	if len(p.pending) > 1<<20 {
		p.gaveUp = true // not a status report, or one gone wild
		p.pending = nil
		return
	}
	for len(p.pending) >= 4 {
		size, err := strconv.ParseUint(string(p.pending[:4]), 16, 16)
		if err != nil || (size > 0 && size < 4) || size > 65520 {
			p.gaveUp = true
			p.pending = nil
			return
		}
		if size == 0 { // flush-pkt: the report is over
			p.pending = p.pending[4:]
			continue
		}
		if len(p.pending) < int(size) {
			return
		}
		line := p.pending[4:size]
		p.pending = p.pending[size:]
		p.handle(line)
	}
	if len(p.pending) == 0 {
		p.pending = nil
	}
}

func (p *pushReport) handle(line []byte) {
	if len(line) == 0 {
		return
	}
	if !p.started {
		p.started = true
		// A side-band frame starts with its band number; a bare report starts
		// with "unpack".
		p.sideband = line[0] >= 1 && line[0] <= 3
	}
	if p.sideband {
		band := line[0]
		line = line[1:]
		if band != 1 {
			return // progress or an error message: not part of the report
		}
	}
	if p.innerOn || looksLikePktStream(line) {
		// The frame carries a pkt-line stream: parse the lines inside it. A
		// stream may be split across frames, so leftovers are kept.
		p.innerOn = true
		p.inner = append(p.inner, line...)
		if len(p.inner) > 1<<20 {
			p.gaveUp = true
			p.inner, p.innerOn = nil, false
			return
		}
		for len(p.inner) >= 4 {
			size, err := strconv.ParseUint(string(p.inner[:4]), 16, 16)
			if err != nil || (size > 0 && size < 4) || size > 65520 {
				p.gaveUp = true // not a status report after all
				p.inner, p.innerOn = nil, false
				return
			}
			if size == 0 { // inner flush-pkt
				p.inner = p.inner[4:]
				continue
			}
			if len(p.inner) < int(size) {
				break // wait for the rest of this line
			}
			p.text(p.inner[4:size])
			p.inner = p.inner[size:]
		}
		if len(p.inner) == 0 {
			p.inner = nil
		}
		return
	}
	p.text(line)
}

// looksLikePktStream reports whether a frame payload starts with a pkt-line
// length. None of the report lines ("unpack ", "ok ", "ng ") begins with four
// hex digits, so this cannot misread a plain line.
func looksLikePktStream(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	for _, c := range b[:4] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (p *pushReport) text(line []byte) {
	text := strings.TrimRight(string(line), "\n")
	switch {
	case strings.HasPrefix(text, "unpack "):
		p.unpack = strings.TrimPrefix(text, "unpack ")
	case strings.HasPrefix(text, "ok "):
		p.verdicts[strings.TrimSpace(text[3:])] = "ok"
	case strings.HasPrefix(text, "ng "):
		ref, reason, _ := strings.Cut(text[3:], " ")
		p.verdicts[strings.TrimSpace(ref)] = strings.TrimSpace(reason)
	}
}

// verdict reports what the platform decided for a ref: "ok", or "ng" with the
// reason it was refused. known is false when the report said nothing about it.
func (p *pushReport) verdict(ref string) (state, reason string, known bool) {
	if p == nil {
		return "", "", false
	}
	if p.unpack != "" && p.unpack != "ok" {
		return "ng", "unpack failed: " + p.unpack, true
	}
	v, ok := p.verdicts[ref]
	if !ok {
		return "", "", false
	}
	if v == "ok" {
		return "ok", "", true
	}
	return "ng", v, true
}

// verdictCount is how many refs the report said something about.
func (p *pushReport) verdictCount() int {
	if p == nil {
		return 0
	}
	return len(p.verdicts)
}

// unrequestedVerdicts lists, sorted, the refs the platform reported on that
// were not among the requested ones.
func (p *pushReport) unrequestedVerdicts(refs []alertRef) []string {
	if p == nil {
		return nil
	}
	var extra []string
	for ref := range p.verdicts {
		asked := false
		for _, r := range refs {
			if r.Ref == ref {
				asked = true
				break
			}
		}
		if !asked {
			extra = append(extra, ref)
		}
	}
	sort.Strings(extra)
	return extra
}
