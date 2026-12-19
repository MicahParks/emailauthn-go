package emailauthn

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
)

const minRSABits = 2048

var ErrInvalidToken = errors.New("access token is invalid")

type AccessTokenClaims struct {
	jwt.RegisteredClaims
	SessionID     string           `json:"sid"`
	ClientID      string           `json:"client_id"`
	AuthTime      *jwt.NumericDate `json:"auth_time,omitempty"`
	ACR           string           `json:"acr"`
	AMR           []string         `json:"amr,omitempty"`
	Scope         string           `json:"scope,omitempty"`
	Email         string           `json:"email"`
	EmailVerified bool             `json:"email_verified"`
	Groups        []string         `json:"groups,omitempty"`
	ExternalID    string           `json:"external_id,omitempty"`
	Claims        map[string]any   `json:"claims,omitempty"`
}

type TokenVerifier struct {
	project string
	keys    keyfunc.Keyfunc
	parser  *jwt.Parser
}

func NewTokenVerifier(ctx context.Context, issuer string, opts ...Option) (*TokenVerifier, error) {
	o := options{httpClient: http.DefaultClient}
	for _, opt := range opts {
		opt(&o)
	}
	return newTokenVerifier(ctx, issuer, o.httpClient, time.Now)
}

func newTokenVerifier(ctx context.Context, issuer string, httpClient *http.Client, now func() time.Time) (*TokenVerifier, error) {
	issuer = strings.TrimRight(issuer, "/")
	parsed, err := url.Parse(issuer)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return nil, fmt.Errorf("issuer %q is not an http or https URL", issuer)
	}
	project := path.Base(parsed.Path)
	if !strings.HasSuffix(parsed.Path, "/projects/"+project) {
		return nil, fmt.Errorf("issuer %q does not end in /projects/{project}", issuer)
	}
	ignoreFirstRequestError := false
	remote, err := keyfunc.NewDefaultOverrideCtx(ctx, []string{issuer + "/.well-known/jwks.json"}, keyfunc.Override{
		Client:                    httpClient,
		NoErrorReturnFirstHTTPReq: &ignoreFirstRequestError,
	})
	if err != nil {
		return nil, fmt.Errorf("load the key set of %s: %w", issuer, err)
	}
	keys, err := keyfunc.New(keyfunc.Options{
		Ctx:          ctx,
		Storage:      remote.Storage(),
		UseWhitelist: []jwkset.USE{"", jwkset.UseSig},
	})
	if err != nil {
		return nil, fmt.Errorf("load the key set of %s: %w", issuer, err)
	}
	return &TokenVerifier{
		project: project,
		keys:    keys,
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{"RS256", "ES256", "EdDSA"}),
			jwt.WithIssuer(issuer),
			jwt.WithAudience(project),
			jwt.WithExpirationRequired(),
			jwt.WithTimeFunc(now),
		),
	}, nil
}

func (v *TokenVerifier) Project() string {
	return v.project
}

func (v *TokenVerifier) Verify(ctx context.Context, accessToken string) (*AccessTokenClaims, error) {
	keys := v.keys.KeyfuncCtx(ctx)
	claims := &AccessTokenClaims{}
	_, err := v.parser.ParseWithClaims(accessToken, claims, func(token *jwt.Token) (any, error) {
		if typ, _ := token.Header["typ"].(string); !isAccessTokenType(typ) {
			return nil, fmt.Errorf("type %q is not at+jwt", typ)
		}
		if kid, _ := token.Header["kid"].(string); kid == "" {
			return nil, errors.New("the header has no kid")
		}
		key, err := keys(token)
		if err != nil {
			return nil, err
		}
		if key, ok := key.(*rsa.PublicKey); ok && key.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("the key is shorter than %d bits", minRSABits)
		}
		return key, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if claims.Subject == "" || claims.SessionID == "" {
		return nil, fmt.Errorf("%w: sub or sid is missing", ErrInvalidToken)
	}
	return claims, nil
}

func isAccessTokenType(typ string) bool {
	return strings.EqualFold(typ, "at+jwt") || strings.EqualFold(typ, "application/at+jwt")
}
