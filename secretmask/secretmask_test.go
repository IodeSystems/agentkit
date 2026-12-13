package secretmask

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestAValueAndItsBase64AreMaskedEvenSplitAcrossWrites(t *testing.T) {
	m := New([]string{"hunter2-secret"})
	if got := m.String("x hunter2-secret " + base64.StdEncoding.EncodeToString([]byte("hunter2-secret"))); strings.Contains(got, "hunter2") || strings.Count(got, Mask) != 2 {
		t.Fatal(got)
	}
	s := m.Extend("other-value-1").Stream()
	out := string(s.Write([]byte("a hunter2-se"))) + string(s.Write([]byte("cret b other-val"))) + string(s.Write([]byte("ue-1"))) + string(s.Flush())
	if out != "a *** b ***" {
		t.Fatal(out)
	}
	var nilM *Masker
	if nilM.String("x") != "x" {
		t.Fatal("nil masks")
	}
}
