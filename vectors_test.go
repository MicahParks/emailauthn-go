package emailauthn

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

type vectors struct {
	Issuer      string            `json:"issuer"`
	Project     string            `json:"project"`
	Client      string            `json:"client"`
	User        string            `json:"user"`
	Session     string            `json:"session"`
	Groups      []string          `json:"groups"`
	Now         int64             `json:"now"`
	JWKS        json.RawMessage   `json:"jwks"`
	RotatedJWKS json.RawMessage   `json:"rotatedJwks"`
	Tokens      map[string]string `json:"tokens"`
	Names       struct {
		Project             string   `json:"project"`
		User                string   `json:"user"`
		Session             string   `json:"session"`
		UserName            string   `json:"userName"`
		SessionName         string   `json:"sessionName"`
		InvalidUserNames    []string `json:"invalidUserNames"`
		InvalidSessionNames []string `json:"invalidSessionNames"`
	} `json:"names"`
	Webhook struct {
		Secret                string `json:"secret"`
		Timestamp             int64  `json:"timestamp"`
		Body                  string `json:"body"`
		Header                string `json:"header"`
		HeaderFromOtherSecret string `json:"headerFromOtherSecret"`
	} `json:"webhook"`
}

func (v vectors) now() time.Time {
	return time.Unix(v.Now, 0)
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}
