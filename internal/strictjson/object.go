// Package strictjson decodes unambiguous JSON objects for scanning and safe edits.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

type object = map[string]any

// Preserve JSON numbers exactly. Standard map decoding silently overwrites
// duplicate keys, so reject ambiguous inputs before editing a user's file.
func readValue(d *json.Decoder, depth int) (any, error) {
	if depth > 128 {
		return nil, errors.New("excessive JSON nesting")
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		value := object{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return nil, err
			}
			k, ok := key.(string)
			if !ok {
				return nil, errors.New("invalid JSON key")
			}
			if _, exists := value[k]; exists {
				return nil, errors.New("duplicate JSON key")
			}
			value[k], err = readValue(d, depth+1)
			if err != nil {
				return nil, err
			}
		}
		_, err := d.Token()
		return value, err
	case json.Delim('['):
		values := []any{}
		for d.More() {
			value, err := readValue(d, depth+1)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		_, err := d.Token()
		return values, err
	default:
		return token, nil
	}
}

// Decode rejects duplicate keys, invalid UTF-8, ambiguous roots and trailing content.
func Decode(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8 in config")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	value, err := readValue(dec, 0)
	if err != nil {
		return nil, err
	}
	obj, ok := value.(object)
	if !ok {
		return nil, errors.New("expected a JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	return obj, nil
}
