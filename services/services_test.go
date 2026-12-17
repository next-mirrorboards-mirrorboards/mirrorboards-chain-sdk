package services_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/services"
)

type validity struct {
	Input string `json:"input"`
	Valid bool   `json:"valid"`
}

type vectors struct {
	Installations []validity `json:"installations"`
	Types         []validity `json:"types"`
}

func readVectors(t *testing.T) vectors {
	t.Helper()

	data, err := os.ReadFile("../testdata/services/vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var v vectors
	if err := decoder.Decode(&v); err != nil {
		t.Fatal(err)
	}

	if len(v.Installations) == 0 || len(v.Types) == 0 {
		t.Fatal("wektory usług są puste")
	}

	return v
}

func TestInstallations(t *testing.T) {
	for _, c := range readVectors(t).Installations {
		if got := services.IsInstallation(c.Input); got != c.Valid {
			t.Errorf("IsInstallation(%q) = %v, oczekiwano %v", c.Input, got, c.Valid)
		}
	}
}

func TestTypes(t *testing.T) {
	for _, c := range readVectors(t).Types {
		if got := services.IsType(c.Input); got != c.Valid {
			t.Errorf("IsType(%q) = %v, oczekiwano %v", c.Input, got, c.Valid)
		}
	}
}
