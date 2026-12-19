package postgres

import (
	"slices"
	"testing"
)

func TestPGArrayScanners(t *testing.T) {
	var ta pgTextArray
	if err := ta.Scan("{}"); err != nil || len(ta) != 0 {
		t.Fatalf("empty array scan failed: %v %v", ta, err)
	}
	if err := ta.Scan(`{"*","gpt-4o,mini","a\"b"}`); err != nil {
		t.Fatalf("quoted array scan failed: %v", err)
	}
	if !slices.Equal([]string(ta), []string{"*", "gpt-4o,mini", `a"b`}) {
		t.Fatalf("unexpected parsed text array: %#v", []string(ta))
	}

	var ia pgInt32Array
	if err := ia.Scan("{429,500,503}"); err != nil {
		t.Fatalf("int32 array scan failed: %v", err)
	}
	if !slices.Equal([]int32(ia), []int32{429, 500, 503}) {
		t.Fatalf("unexpected parsed int32 array: %#v", []int32(ia))
	}
}
