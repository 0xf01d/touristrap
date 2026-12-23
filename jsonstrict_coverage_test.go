package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONStrictCoverageValidValues(t *testing.T) {
	t.Run("object with unknown fields allowed", func(t *testing.T) {
		var target struct {
			Known string `json:"known"`
		}
		if err := decodeStrictJSON([]byte(`{"known":"value","unknown":true}`), &target, false); err != nil {
			t.Fatal(err)
		}
		if target.Known != "value" {
			t.Fatalf("known = %q", target.Known)
		}
	})

	t.Run("nested arrays objects and scalars", func(t *testing.T) {
		var target struct {
			Items []struct {
				Name   string         `json:"name"`
				Count  json.Number    `json:"count"`
				Active bool           `json:"active"`
				Meta   map[string]any `json:"meta"`
			} `json:"items"`
		}
		input := `{"items":[{"name":"first","count":12,"active":true,"meta":{"nested":[null,"x",1.5]}}]}`
		if err := decodeStrictJSON([]byte(input), &target, true); err != nil {
			t.Fatal(err)
		}
		if len(target.Items) != 1 || target.Items[0].Name != "first" || target.Items[0].Count.String() != "12" || !target.Items[0].Active {
			t.Fatalf("decoded value = %+v", target)
		}
	})

	t.Run("top level array and scalar", func(t *testing.T) {
		var array []int
		if err := decodeStrictJSON([]byte(`[1,2,3]`), &array, true); err != nil {
			t.Fatal(err)
		}
		if len(array) != 3 || array[2] != 3 {
			t.Fatalf("array = %v", array)
		}
		var scalar string
		if err := decodeStrictJSON([]byte(`"hello"`), &scalar, true); err != nil {
			t.Fatal(err)
		}
		if scalar != "hello" {
			t.Fatalf("scalar = %q", scalar)
		}
	})
}

func TestJSONStrictCoverageErrors(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		target  any
		wantErr string
	}{
		{name: "empty input", input: ``, target: new(any), wantErr: "EOF"},
		{name: "malformed initial token", input: `{`, target: new(any), wantErr: "unexpected end of JSON input"},
		{name: "unterminated object", input: `{"key":1`, target: new(any), wantErr: "unexpected end of JSON input"},
		{name: "unterminated nested array", input: `{"key":[1,2`, target: new(any), wantErr: "unexpected end of JSON input"},
		{name: "duplicate nested key", input: `{"outer":{"key":1,"key":2}}`, target: new(any), wantErr: `duplicate object key "key"`},
		{name: "error while reading object key", input: `{"key":1,}`, target: new(any), wantErr: "invalid character"},
		{name: "error while reading object value", input: `{"key":tru}`, target: new(any), wantErr: "invalid character"},
		{name: "error while reading array value", input: `[1,tru]`, target: new(any), wantErr: "invalid character"},
		{name: "mismatched array closing delimiter", input: `[1}`, target: new(any), wantErr: "invalid character '}' after array element"},
		{name: "mismatched object closing delimiter", input: `{"key":1]`, target: new(any), wantErr: "invalid character ']' after object key:value pair"},
		{name: "multiple values", input: `{} {}`, target: new(any), wantErr: "multiple JSON values"},
		{name: "trailing malformed data", input: `{} trailing`, target: new(any), wantErr: "trailing data after JSON value"},
		{name: "target type mismatch", input: `{"key":"value"}`, target: new(struct {
			Key int `json:"key"`
		}), wantErr: "cannot unmarshal string"},
		{name: "scalar target type mismatch", input: `"value"`, target: new(int), wantErr: "cannot unmarshal string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := decodeStrictJSON([]byte(tt.input), tt.target, true)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestJSONStrictCoverageDirectDecoderErrors(t *testing.T) {
	dec := json.NewDecoder(bytes.NewReader(nil))
	err := decodeValue(dec, json.Delim('}'), new(any), true)
	if err == nil || !strings.Contains(err.Error(), "unexpected JSON delimiter") {
		t.Fatalf("error = %v", err)
	}
}

func TestJSONStrictCoverageAssignDecodedMarshalError(t *testing.T) {
	err := assignDecoded(make(chan int), new(any), true)
	if err == nil || !strings.Contains(err.Error(), "unsupported type") {
		t.Fatalf("error = %v", err)
	}
}

// Regression test for a confirmed bug: DisallowUnknownFields is applied to the
// token decoder, but assignDecoded uses a new decoder without that setting.
func TestJSONStrictCoverageRejectsUnknownFields(t *testing.T) {
	var target struct {
		Known string `json:"known"`
	}
	err := decodeStrictJSON([]byte(`{"known":"value","unknown":true}`), &target, true)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown field error = %v, want unknown field rejection", err)
	}
}
