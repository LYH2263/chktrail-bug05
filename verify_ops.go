package chktrail

import (
	"context"
	"fmt"

	"github.com/LYH2263/go-chktrail/internal/chain"
	"github.com/LYH2263/go-chktrail/internal/hashlink"
)

func (t *Trail) VerifyChain(ctx context.Context) (VerifyReport, error) {
	if err := ctx.Err(); err != nil {
		return VerifyReport{}, err
	}
	if err := t.checkOpen(); err != nil {
		return VerifyReport{}, err
	}
	entries := t.store.Snapshot()
	ok, brk := hashlink.VerifySequence(chain.ToViews(entries))
	rep := VerifyReport{
		OK:      true,
		Entries: len(entries),
	}
	if !ok {
		rep.OK = false
		rep.BrokenAt = brk.AtSeq
		rep.Message = brk.Message
	}
	segs := t.segments.List()
	for _, s := range segs {
		segEntries := chain.FilterSegment(entries, s.ID)
		if len(segEntries) == 0 {
			continue
		}
		// Per-segment diagnostics only: a non-leading segment's first entry
		// legitimately points back at another segment's tail rather than
		// genesis, so a segment-level "first prev not genesis" result is not a
		// chain break. The global walk above is the authoritative OK signal.
		subOK, _ := hashlink.VerifySequence(chain.ToViews(segEntries))
		if subOK {
			rep.SegmentsOK++
		} else {
			rep.SegmentsFail++
		}
	}
	if t.audit != nil {
		t.audit.Printf("verify ok=%v entries=%d", ok, len(entries))
	}
	return rep, nil
}

func (t *Trail) HeadHash() []byte {
	return chain.HeadHash(t.store.Snapshot())
}

func (t *Trail) ListEntries() []Entry {
	return entriesFromChain(t.store.Snapshot())
}

func (t *Trail) FormatVerify(rep VerifyReport) string {
	if rep.OK {
		return fmt.Sprintf("chain ok entries=%d segments_ok=%d", rep.Entries, rep.SegmentsOK)
	}
	return fmt.Sprintf("chain broken at seq=%d: %s", rep.BrokenAt, rep.Message)
}
