package emailauthn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type keySetTransport struct {
	t        *testing.T
	url      string
	status   int
	sets     []json.RawMessage
	requests atomic.Int32
}

func (k *keySetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != k.url {
		k.t.Errorf("requested %s, want %s", req.URL, k.url)
	}
	n := int(k.requests.Add(1))
	status := k.status
	if status == 0 {
		status = http.StatusOK
	}
	body := []byte("unavailable")
	if status == http.StatusOK {
		body = k.sets[min(n, len(k.sets))-1]
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
		Request:    req,
	}, nil
}

func newTestVerifier(t *testing.T, v vectors, transport *keySetTransport) (*TokenVerifier, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	transport.t = t
	return newTokenVerifier(ctx, v.Issuer, &http.Client{Transport: transport}, v.now)
}

func TestTokenVerifier(t *testing.T) {
	v := loadVectors(t)
	issued := v.now().Add(-time.Minute)
	base := AccessTokenClaims{
		SessionID:     v.Session,
		ClientID:      v.Project,
		ACR:           "aal1",
		AMR:           []string{"email"},
		Email:         "ada@example.com",
		EmailVerified: true,
	}
	tests := map[string]struct {
		token   string
		invalid bool
		want    func(c *AccessTokenClaims, audience *[]string)
	}{
		"RS256":              {token: "rs256"},
		"ES256":              {token: "es256"},
		"EdDSA":              {token: "eddsa"},
		"application/at+jwt": {token: "applicationAtJwt"},
		"custom claims": {token: "customClaims", want: func(c *AccessTokenClaims, _ *[]string) {
			c.EmailVerified = false
			c.Claims = map[string]any{"role": "admin", "plan": map[string]any{"seats": float64(5)}}
			c.Groups = v.Groups
			c.ExternalID = "customer-42"
			c.ACR = "aal2"
			c.AMR = []string{"pwd", "otp", "mfa"}
		}},
		"an audience array": {token: "arrayAudience", want: func(c *AccessTokenClaims, audience *[]string) {
			*audience = []string{v.Project, v.Client}
			c.ClientID = v.Client
			c.Scope = "openid email"
		}},
		"expired":                       {token: "expired", invalid: true},
		"no expiry":                     {token: "noExpiry", invalid: true},
		"another issuer":                {token: "wrongIssuer", invalid: true},
		"another audience":              {token: "wrongAudience", invalid: true},
		"an array without the project":  {token: "wrongArrayAudience", invalid: true},
		"forged signature":              {token: "forgedSignature", invalid: true},
		"HS256":                         {token: "hs256", invalid: true},
		"unknown key":                   {token: "unknownKey", invalid: true},
		"the ID token type":             {token: "wrongType", invalid: true},
		"no type":                       {token: "noType", invalid: true},
		"no key ID":                     {token: "noKeyId", invalid: true},
		"an ID token":                   {token: "idToken", invalid: true},
		"a key the cached set lacks":    {token: "rotatedKey", invalid: true},
		"something that is not a token": {token: "", invalid: true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			transport := &keySetTransport{url: v.Issuer + "/.well-known/jwks.json", sets: []json.RawMessage{v.JWKS}}
			verifier, err := newTestVerifier(t, v, transport)
			if err != nil {
				t.Fatalf("newTokenVerifier: %v", err)
			}
			token := "ea_sk_example"
			if test.token != "" {
				var ok bool
				if token, ok = v.Tokens[test.token]; !ok {
					t.Fatalf("no vector %q", test.token)
				}
			}
			claims, err := verifier.Verify(t.Context(), token)
			if test.invalid {
				if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("err = %v, want ErrInvalidToken", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			want := base
			audience := []string{v.Project}
			if test.want != nil {
				test.want(&want, &audience)
			}
			if claims.Issuer != v.Issuer || claims.Subject != v.User || !slices.Equal(claims.Audience, audience) {
				t.Errorf("iss = %q, sub = %q, aud = %v", claims.Issuer, claims.Subject, claims.Audience)
			}
			if claims.ID != "0195c2de-7c4a-7000-8000-00000000d101" {
				t.Errorf("jti = %q", claims.ID)
			}
			if !claims.ExpiresAt.Equal(issued.Add(15*time.Minute)) || !claims.IssuedAt.Equal(issued) || claims.AuthTime == nil || !claims.AuthTime.Equal(issued) {
				t.Errorf("exp = %v, iat = %v, auth_time = %v", claims.ExpiresAt, claims.IssuedAt, claims.AuthTime)
			}
			got := *claims
			got.RegisteredClaims = jwt.RegisteredClaims{}
			got.AuthTime = nil
			if !reflect.DeepEqual(got, want) {
				t.Errorf("claims = %+v, want %+v", got, want)
			}
			if verifier.Project() != v.Project {
				t.Errorf("project = %q", verifier.Project())
			}
		})
	}
}

func TestTokenVerifierChecksTheKey(t *testing.T) {
	v := loadVectors(t)
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]struct {
		change  func(key map[string]any)
		invalid bool
	}{
		"as published":     {change: func(map[string]any) {}},
		"no use":           {change: func(key map[string]any) { delete(key, "use") }},
		"for encryption":   {change: func(key map[string]any) { key["use"] = "enc" }, invalid: true},
		"for another alg":  {change: func(key map[string]any) { key["alg"] = "PS256" }, invalid: true},
		"under 2,048 bits": {change: func(key map[string]any) { key["n"] = base64.RawURLEncoding.EncodeToString(short.N.Bytes()) }, invalid: true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var set struct {
				Keys []map[string]any `json:"keys"`
			}
			if err := json.Unmarshal(v.JWKS, &set); err != nil {
				t.Fatal(err)
			}
			for _, key := range set.Keys {
				if key["kty"] == "RSA" {
					test.change(key)
				}
			}
			changed, err := json.Marshal(set)
			if err != nil {
				t.Fatal(err)
			}
			transport := &keySetTransport{url: v.Issuer + "/.well-known/jwks.json", sets: []json.RawMessage{changed}}
			verifier, err := newTestVerifier(t, v, transport)
			if err != nil {
				t.Fatalf("newTokenVerifier: %v", err)
			}
			_, err = verifier.Verify(t.Context(), v.Tokens["rs256"])
			if test.invalid != errors.Is(err, ErrInvalidToken) || !test.invalid && err != nil {
				t.Fatalf("err = %v, want invalid = %t", err, test.invalid)
			}
		})
	}
}

func TestTokenVerifierCachesAndRefetchesOnAnUnknownKey(t *testing.T) {
	v := loadVectors(t)
	transport := &keySetTransport{url: v.Issuer + "/.well-known/jwks.json", sets: []json.RawMessage{v.JWKS, v.RotatedJWKS}}
	verifier, err := newTestVerifier(t, v, transport)
	if err != nil {
		t.Fatalf("newTokenVerifier: %v", err)
	}
	for range 3 {
		if _, err := verifier.Verify(t.Context(), v.Tokens["rs256"]); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	}
	if got := transport.requests.Load(); got != 1 {
		t.Fatalf("key set requests = %d, want 1", got)
	}
	if _, err := verifier.Verify(t.Context(), v.Tokens["rotatedKey"]); err != nil {
		t.Fatalf("Verify with the rotated key: %v", err)
	}
	if _, err := verifier.Verify(t.Context(), v.Tokens["rotatedKey"]); err != nil {
		t.Fatalf("Verify with the rotated key again: %v", err)
	}
	if got := transport.requests.Load(); got != 2 {
		t.Fatalf("key set requests = %d, want 2", got)
	}
}

func TestNewTokenVerifier(t *testing.T) {
	v := loadVectors(t)
	tests := map[string]struct {
		issuer string
		status int
	}{
		"not a URL":            {issuer: "auth.example.com"},
		"not HTTP":             {issuer: "ftp://auth.example.com/api/projects/p"},
		"no project":           {issuer: "https://auth.example.com/api"},
		"no project ID":        {issuer: "https://auth.example.com/api/projects/"},
		"key set unavailable":  {issuer: v.Issuer, status: http.StatusServiceUnavailable},
		"key set is not found": {issuer: v.Issuer, status: http.StatusNotFound},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			transport := &keySetTransport{t: t, url: test.issuer + "/.well-known/jwks.json", status: test.status}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			if _, err := newTokenVerifier(ctx, test.issuer, &http.Client{Transport: transport}, v.now); err == nil {
				t.Fatal("newTokenVerifier succeeded")
			}
		})
	}
	transport := &keySetTransport{url: v.Issuer + "/.well-known/jwks.json", sets: []json.RawMessage{v.JWKS}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	transport.t = t
	verifier, err := NewTokenVerifier(ctx, v.Issuer+"/", WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatalf("NewTokenVerifier with a trailing slash: %v", err)
	}
	if _, err := verifier.Verify(ctx, v.Tokens["rs256"]); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want ErrInvalidToken for a token that expired in 2026", err)
	}
}
