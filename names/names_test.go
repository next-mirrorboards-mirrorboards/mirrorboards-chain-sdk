package names_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/names"
)

type split struct {
	Owner *string `json:"owner"`
	Label string  `json:"label"`
}

type vectors struct {
	Labels []struct {
		Input string `json:"input"`
		Valid bool   `json:"valid"`
	} `json:"labels"`
	Names []struct {
		Input string `json:"input"`
		Split *split `json:"split"`
	} `json:"names"`
}

func readVectors(t *testing.T) vectors {
	t.Helper()

	data, err := os.ReadFile("../testdata/names/vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var v vectors
	if err := decoder.Decode(&v); err != nil {
		t.Fatal(err)
	}

	if len(v.Labels) == 0 || len(v.Names) == 0 {
		t.Fatal("wektory nazw są puste")
	}

	return v
}

func TestLabels(t *testing.T) {
	for _, c := range readVectors(t).Labels {
		if got := names.IsLabel(c.Input); got != c.Valid {
			t.Errorf("IsLabel(%q) = %v, oczekiwano %v", c.Input, got, c.Valid)
		}
	}
}

func TestNames(t *testing.T) {
	for _, c := range readVectors(t).Names {
		got, ok := names.Split(c.Input)

		if c.Split == nil {
			if ok {
				t.Errorf("Split(%q) = %#v, oczekiwano odmowy", c.Input, got)
			}

			continue
		}

		want := names.Name{Label: c.Split.Label}
		if c.Split.Owner != nil {
			want.Owner = *c.Split.Owner
		}

		if !ok || got != want {
			t.Errorf("Split(%q) = %#v, %v, oczekiwano %#v", c.Input, got, ok, want)
		}

		if got.String() != c.Input {
			t.Errorf("Split(%q).String() = %q", c.Input, got.String())
		}

		if names.IsTopLevel(c.Input) != (c.Split.Owner == nil) {
			t.Errorf("IsTopLevel(%q) = %v", c.Input, names.IsTopLevel(c.Input))
		}
	}
}
