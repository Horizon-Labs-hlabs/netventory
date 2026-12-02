package secretbox

import (
	"bytes"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := b.Seal([]byte("hunter2"), "connector:1")
	if err != nil {
		t.Fatal(err)
	}
	pt, err := b.Open(ct, "connector:1")
	if err != nil || string(pt) != "hunter2" {
		t.Fatalf("roundtrip failed: %v %q", err, pt)
	}
	if _, err := b.Open(ct, "connector:2"); err == nil {
		t.Fatal("ciphertext must be bound to its context")
	}
	ct[len(ct)-1] ^= 1
	if _, err := b.Open(ct, "connector:1"); err == nil {
		t.Fatal("tampering must be detected")
	}
}
