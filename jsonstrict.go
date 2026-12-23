package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// decodeStrictJSON rejects trailing data and duplicate object keys at every depth.
func decodeStrictJSON(data []byte, target any, disallowUnknown bool) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	if err := decodeValue(dec, token, target, disallowUnknown); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func decodeValue(dec *json.Decoder, token json.Token, target any, disallowUnknown bool) error {
	delim, ok := token.(json.Delim)
	if !ok {
		return decodeScalar(token, target, disallowUnknown)
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		seen := make(map[string]struct{})
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyToken.(string)
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate object key %q", key)
			}
			seen[key] = struct{}{}
			valueToken, err := dec.Token()
			if err != nil {
				return err
			}
			var value any
			if err := decodeValue(dec, valueToken, &value, disallowUnknown); err != nil {
				return err
			}
			obj[key] = value
		}
		_, err := dec.Token()
		if err != nil {
			return err
		}
		return assignDecoded(obj, target, disallowUnknown)
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			valueToken, err := dec.Token()
			if err != nil {
				return err
			}
			var value any
			if err := decodeValue(dec, valueToken, &value, disallowUnknown); err != nil {
				return err
			}
			arr = append(arr, value)
		}
		_, err := dec.Token()
		if err != nil {
			return err
		}
		return assignDecoded(arr, target, disallowUnknown)
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func decodeScalar(token json.Token, target any, disallowUnknown bool) error {
	return assignDecoded(token, target, disallowUnknown)
}

func assignDecoded(value any, target any, disallowUnknown bool) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(target); err != nil {
		return err
	}
	return nil
}
