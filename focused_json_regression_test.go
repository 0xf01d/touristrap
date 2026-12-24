package main

import (
	"strings"
	"testing"
)

func TestFocusedReviewStrictUpstreamJSONAndSecretBytes(t *testing.T) {
	var target struct {
		JWT string `json:"jwt"`
	}
	if err := readBoundedStrictJSON(strings.NewReader(`{"jwt":"first"}{"jwt":"second"}`), 1<<20, &target); err == nil {
		t.Fatal("trailing upstream JSON accepted")
	}
	if err := readBoundedStrictJSON(strings.NewReader(`{"jwt":"first","jwt":"second"}`), 1<<20, &target); err == nil {
		t.Fatal("duplicate upstream key accepted")
	}
	if err := readBoundedStrictJSON(strings.NewReader(`{"jwt":"first"}`), 4, &target); err == nil {
		t.Fatal("oversized upstream response accepted")
	}
	if err := readBoundedStrictJSON(strings.NewReader(`{"jwt":"first"}`), 1<<20, &target); err != nil || target.JWT != "first" {
		t.Fatalf("valid upstream JSON = %+v, %v", target, err)
	}
}
