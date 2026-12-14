package vault

import (
	"bytes"
	"testing"
)

func TestDeriveSealKeyIsStable(t *testing.T) {
	seed := []byte("operator-seed-0123456789")
	chip := []byte("chip-secret")
	bind := []byte("measurement-bind")

	a, err := DeriveSealKey(seed, chip, bind)
	if err != nil {
		t.Fatal(err)
	}
	b, err := DeriveSealKey(seed, chip, bind)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PublicKey().Bytes(), b.PublicKey().Bytes()) {
		t.Fatal("seal key is not deterministic for the same material")
	}
	c, err := DeriveSealKey(seed, []byte("other-chip"), bind)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.PublicKey().Bytes(), c.PublicKey().Bytes()) {
		t.Fatal("seal key did not change when the chip secret changed")
	}
}
