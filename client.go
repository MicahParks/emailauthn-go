package emailauthn

import (
	"context"
	"net/http"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"

	"github.com/MicahParks/emailauthn-go/gen/emailauthn/v1/emailauthnv1connect"
)

const (
	DefaultMaxRetries    = 2
	DefaultMaxRetryDelay = 2 * time.Second
)

type Client struct {
	Flows            emailauthnv1connect.FlowServiceClient
	Users            emailauthnv1connect.UserServiceClient
	UserEmails       emailauthnv1connect.UserEmailServiceClient
	Sessions         emailauthnv1connect.SessionServiceClient
	Passwords        emailauthnv1connect.PasswordServiceClient
	Totp             emailauthnv1connect.TotpServiceClient
	Passkeys         emailauthnv1connect.PasskeyServiceClient
	SocialIdentities emailauthnv1connect.SocialIdentityServiceClient
	Groups           emailauthnv1connect.GroupServiceClient
	ProjectConfig    emailauthnv1connect.ProjectConfigServiceClient
}

type Option func(*options)

type options struct {
	httpClient    *http.Client
	maxRetries    int
	maxRetryDelay time.Duration
}

func WithHTTPClient(httpClient *http.Client) Option {
	return func(o *options) {
		o.httpClient = httpClient
	}
}

func WithRetries(maxRetries int, maxRetryDelay time.Duration) Option {
	return func(o *options) {
		o.maxRetries = maxRetries
		o.maxRetryDelay = maxRetryDelay
	}
}

func NewClient(apiKey, baseURL string, opts ...Option) *Client {
	o := options{httpClient: http.DefaultClient, maxRetries: DefaultMaxRetries, maxRetryDelay: DefaultMaxRetryDelay}
	for _, opt := range opts {
		opt(&o)
	}
	interceptors := []connect.ClientInterceptor{bearer(apiKey)}
	if o.maxRetries > 0 {
		interceptors = append([]connect.ClientInterceptor{retryRateLimited(o.maxRetries, o.maxRetryDelay)}, interceptors...)
	}
	client := connect.NewClient(connecthttp.NewTransport(o.httpClient, baseURL), interceptors...)
	return &Client{
		Flows:            emailauthnv1connect.NewFlowServiceClient(client),
		Users:            emailauthnv1connect.NewUserServiceClient(client),
		UserEmails:       emailauthnv1connect.NewUserEmailServiceClient(client),
		Sessions:         emailauthnv1connect.NewSessionServiceClient(client),
		Passwords:        emailauthnv1connect.NewPasswordServiceClient(client),
		Totp:             emailauthnv1connect.NewTotpServiceClient(client),
		Passkeys:         emailauthnv1connect.NewPasskeyServiceClient(client),
		SocialIdentities: emailauthnv1connect.NewSocialIdentityServiceClient(client),
		Groups:           emailauthnv1connect.NewGroupServiceClient(client),
		ProjectConfig:    emailauthnv1connect.NewProjectConfigServiceClient(client),
	}
}

func bearer(apiKey string) connect.ClientInterceptor {
	return func(next connect.ClientFunc) connect.ClientFunc {
		return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
			info, ok := connect.CallInfoForClientContext(ctx)
			if !ok {
				ctx, info = connect.NewClientContext(ctx)
			}
			info.RequestHeader().Set("Authorization", "Bearer "+apiKey)
			return next(ctx, spec)
		}
	}
}
