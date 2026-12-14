package trust

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

type canonVector struct {
	Name      string `json:"name"`
	Input     string `json:"input"`
	InputHex  string `json:"input_hex"`
	Canonical string `json:"canonical"`
	SHA256    string `json:"sha256"`
	Refused   bool   `json:"refused"`
}

// The vectors iodesystems/trust checks its own implementation against
// are the ones this one passes: a drift between the two would name one
// set of args by two hashes, and every admission would fail (or worse,
// one implementation would accept what the other refused).
func TestCanonicalJSONMatchesItsPublishedVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/canonical-json-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []canonVector `json:"vectors"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) < 30 {
		t.Fatalf("only %d vectors", len(doc.Vectors))
	}
	for _, v := range doc.Vectors {
		in := []byte(v.Input)
		if v.InputHex != "" {
			if in, err = hex.DecodeString(v.InputHex); err != nil {
				t.Fatal(err)
			}
		}
		got, err := CanonicalJSON(in)
		if v.Refused {
			if !errors.Is(err, ErrNotCanonicalJSON) {
				t.Errorf("%s: %q accepted as %q", v.Name, in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if string(got) != v.Canonical {
			t.Errorf("%s:\n got %q\nwant %q", v.Name, got, v.Canonical)
		}
		if SHA256Hex(got) != v.SHA256 {
			t.Errorf("%s: sha256 %s, want %s", v.Name, SHA256Hex(got), v.SHA256)
		}
		// Canonical is a fixed point.
		if again, err := CanonicalJSON(got); err != nil || string(again) != string(got) {
			t.Errorf("%s: not a fixed point: %q, %v", v.Name, again, err)
		}
	}
}

// Key order and whitespace are the encoder's, not the args': two
// encodings of one object are one hash.
func TestKeyOrderAndWhitespaceCanonicalizeToOneHash(t *testing.T) {
	a, err1 := CanonicalJSON([]byte(`{"version":"1.4.2","environment":"prod","opts":{"b":true,"a":[1,2]}}`))
	b, err2 := CanonicalJSON([]byte("{\n  \"opts\" : { \"a\" : [ 1 , 2 ] , \"b\" : true },\r\n  \"environment\": \"prod\",\t\"version\": \"1.4\\u002e2\"\n}\n"))
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	if SHA256Hex(a) != SHA256Hex(b) {
		t.Fatalf("%s\n%s", a, b)
	}
}

// Which of two equal names a consumer's parser keeps (Go's: the last;
// others: the first) is not something a person can see.
func TestDuplicateKeysAreRefused(t *testing.T) {
	for _, in := range []string{`{"v":"1.4.2","v":"1.4.3"}`, `{"a":{"x":1,"\u0078":2}}`, `[{"k":1},{"k":2,"k":3}]`} {
		if _, err := CanonicalJSON([]byte(in)); !errors.Is(err, ErrNotCanonicalJSON) || !strings.Contains(err.Error(), "twice") {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestCanonicalJSONRefusesDeepNesting(t *testing.T) {
	deep := strings.Repeat("[", maxCanonDepth+1) + strings.Repeat("]", maxCanonDepth+1)
	if _, err := CanonicalJSON([]byte(deep)); !errors.Is(err, ErrNotCanonicalJSON) {
		t.Fatal(err)
	}
	ok := strings.Repeat("[", maxCanonDepth) + strings.Repeat("]", maxCanonDepth)
	if _, err := CanonicalJSON([]byte(ok)); err != nil {
		t.Fatal(err)
	}
}
