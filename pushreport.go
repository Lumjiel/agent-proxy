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
// band 1. Anything unexpected only stops the parsing; the bytes keep flowing
// unchanged.
type pushReport struct {
	rc       io.ReadCloser
	pending  []byte
	started  bool
	sideband bool
	gaveUp   bool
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
