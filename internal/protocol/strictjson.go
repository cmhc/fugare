package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ValidateJSONShape rejects invalid JSON, duplicate object keys, and null
// values anywhere in the document. Contracts using it are strict: fields are
// either absent or have the declared non-null type.
func ValidateJSONShape(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := scanJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return fmt.Errorf("invalid trailing JSON: %w", err)
	}
	return nil
}

func scanJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			seen := make(map[string]struct{})
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := kt.(string)
				if !ok {
					return errors.New("object key must be a string")
				}
				if _, dup := seen[key]; dup {
					return fmt.Errorf("duplicate key %q", key)
				}
				seen[key] = struct{}{}
				if err := scanJSONValue(dec); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if d, ok := end.(json.Delim); !ok || d != '}' {
				return errors.New("unterminated object")
			}
		case '[':
			for dec.More() {
				if err := scanJSONValue(dec); err != nil {
					return err
				}
			}
			end, err := dec.Token()
			if err != nil {
				return err
			}
			if d, ok := end.(json.Delim); !ok || d != ']' {
				return errors.New("unterminated array")
			}
		default:
			return fmt.Errorf("unexpected delimiter %q", t)
		}
	case nil:
		return errors.New("null values are not allowed")
	default:
		return nil
	}
	return nil
}

// DecodeStrictObject decodes a JSON object into dst, rejecting unknown fields,
// duplicate keys, null values, non-object roots, wrong types, and trailing
// data. An empty raw value is treated as an empty object {}.
func DecodeStrictObject(raw []byte, dst any, maxBytes int) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if len(trimmed) > maxBytes {
		return fmt.Errorf("arguments are %d bytes, exceeding %d", len(trimmed), maxBytes)
	}
	if trimmed[0] != '{' || !json.Valid(trimmed) {
		return errors.New("value must be a valid JSON object")
	}
	if err := ValidateJSONShape(trimmed); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data")
	}
	return nil
}
