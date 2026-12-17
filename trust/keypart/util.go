package keypart

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// strictJSON decodes exactly one JSON value into v, refusing unknown
// fields and trailing data: a typo in a request is an error, not a
// silently ignored option.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}
