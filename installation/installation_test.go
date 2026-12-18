package installation_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/installation"
	installationv1 "github.com/next-mirrorboards-mirrorboards/mirrorboards-chain-sdk/mirrorboards/installation/v1"
)

type vectors struct {
	Description string `json:"description"`
	Endpoints   []struct {
		Input string `json:"input"`
		Valid bool   `json:"valid"`
	} `json:"endpoints"`
	Installations []struct {
		Installation struct {
			ChainID string `json:"chain_id"`
			Aura    string `json:"aura"`
		} `json:"installation"`
		Valid bool `json:"valid"`
	} `json:"installations"`
}

func readVectors(t *testing.T) vectors {
	t.Helper()

	data, err := os.ReadFile("../testdata/installation/vectors.json")
	if err != nil {
		t.Fatal(err)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var v vectors
	if err := decoder.Decode(&v); err != nil {
		t.Fatal(err)
	}

	if len(v.Endpoints) == 0 || len(v.Installations) == 0 {
		t.Fatal("the installation vectors are empty")
	}

	return v
}

func TestEndpointsFollowTheVectors(t *testing.T) {
	for _, c := range readVectors(t).Endpoints {
		if got := installation.IsEndpoint(c.Input); got != c.Valid {
			t.Errorf("IsEndpoint(%q) = %v, want %v", c.Input, got, c.Valid)
		}
	}
}

func TestInstallationsFollowTheVectors(t *testing.T) {
	for _, c := range readVectors(t).Installations {
		err := installationv1.ValidateInstallation(installationv1.Installation{ChainId: c.Installation.ChainID, Aura: c.Installation.Aura})
		if (err == nil) != c.Valid {
			t.Errorf("ValidateInstallation(%+v) = %v, want valid %v", c.Installation, err, c.Valid)
		}
	}
}
