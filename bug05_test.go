package chktrail_test

import (
	"context"
	"testing"
)

func TestBug05_VerifyDetectsTamper(t *testing.T) {
	tr := newTrail(t)
	mustAppend(t, tr, "s1", "a", []byte("1"))
	mustAppend(t, tr, "s1", "b", []byte("2"))
	snap, err := tr.ExportChain()
	if err != nil {
		t.Fatal(err)
	}
	snap.Entries[0].Hash = append([]byte(nil), snap.Entries[0].Hash...)
	snap.Entries[0].Hash[0] ^= 0xff
	if err := tr.ImportChain(snap); err != nil {
		t.Fatal(err)
	}
	rep, err := tr.VerifyChain(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK {
		t.Fatal("tampered chain must not verify")
	}
}
