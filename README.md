# emailauthn-go

The Go SDK for [EmailAuthn](https://emailauthn.com): sign-in by email code and link, password, passkey, social provider, and authenticator app; users, sessions, and groups.

## Install

```sh
go get github.com/MicahParks/emailauthn-go@v0.1.0
```

Go 1.26 or later.

## Client

```go
import (
	"github.com/MicahParks/emailauthn-go"
	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
	"google.golang.org/protobuf/proto"
)

client := emailauthn.NewClient(os.Getenv("EMAILAUTHN_API_KEY"), os.Getenv("EMAILAUTHN_BASE_URL"))
```

The base URL is your instance's public URL plus `/api`, such as `https://auth.example.com/api`. The client holds one generated [Connect](https://connectrpc.com) client per service: `client.Flows`, `client.Users`, `client.UserEmails`, `client.Sessions`, `client.Passwords`, `client.Totp`, `client.Passkeys`, `client.SocialIdentities`, `client.Groups`, and `client.ProjectConfig`. The key (a secret `ea_sk_…` or a publishable `ea_pk_…`) is sent as `Authorization: Bearer <key>`; a user's access token in its place calls the self-service methods as that user. `emailauthn.WithHTTPClient` replaces `http.DefaultClient`.

A call refused with `RATE_LIMITED` whose `google.rpc.RetryInfo` asks for at most 2 seconds is retried after that delay plus up to 100 ms of jitter, at most twice; the wait ends with `ctx`. An hourly limit asks for the time to the next clock hour, so it surfaces at once unless the hour is under 2 seconds away. `emailauthn.WithRetries(maxRetries, maxRetryDelay)` changes both; `WithRetries(0, 0)` turns retries off.

Messages use the Protobuf [Opaque API](https://go.dev/blog/protobuf-opaque): build with `X_builder{…}.Build()`, read with `GetX()` and `HasX()`. Every field tracks presence, so builders take pointers: `proto.String`, `proto.Bool`, `SomeEnum_VALUE.Enum()`.

## Sign in

Every sign-in is a flow. Create one for the address; EmailAuthn emails a code and a link. Keep the flow's name and its flow token: every later call for the flow needs them.

```go
created, err := client.Flows.CreateFlow(ctx, emailauthnv1.CreateFlowRequest_builder{
	Intent:           emailauthnv1.FlowIntent_FLOW_INTENT_SIGN_IN.Enum(),
	Email:            proto.String("ada@example.com"),
	EndUserIpAddress: proto.String(r.RemoteAddr),
	EndUserAgent:     proto.String(r.UserAgent()),
}.Build())
if err != nil {
	return err
}
flowName, flowToken := created.GetFlow().GetName(), created.GetFlowToken()
```

Submit the code the user typed. When the flow is done, the result holds the user and the session's tokens.

```go
advanced, err := client.Flows.AdvanceFlow(ctx, emailauthnv1.AdvanceFlowRequest_builder{
	Name:      proto.String(flowName),
	FlowToken: proto.String(flowToken),
	Input: emailauthnv1.FlowInput_builder{
		EmailCode: proto.String(code),
	}.Build(),
}.Build())
if err != nil {
	return err
}
if result := advanced.GetResult(); result != nil {
	user := result.GetUser()
	accessToken, refreshToken := result.GetAccessToken(), result.GetRefreshToken()
}
```

Until then, `advanced.GetFlow().GetStep()` says what to ask for next: a code, a password, a passkey, a second factor, an enrollment. Passwords, passkeys, social sign-in, and authenticator apps are inputs to the same flow (`FlowInput`); the project's sign-in policy decides which it offers. `client.Flows.GetFlow` reads the flow's state and step again.

The email's link is one of the project's redirect URIs with a `token` query parameter. The handler at that URI exchanges it, naming the flow this browser started (a secret key sends `Flow`; `FlowToken` is for a publishable key, and a secret key's is ignored):

```go
func callback(w http.ResponseWriter, r *http.Request) {
	verified, err := client.Flows.VerifyEmailLink(r.Context(), emailauthnv1.VerifyEmailLinkRequest_builder{
		LinkToken: proto.String(r.URL.Query().Get("token")),
		Flow:      proto.String(flowNameFromCookie(r)),
	}.Build())
	if err != nil || verified.GetResult() == nil {
		http.Error(w, "this link is not valid", http.StatusBadRequest)
		return
	}
	startSession(w, verified.GetResult().GetAccessToken(), verified.GetResult().GetRefreshToken())
}
```

A link opened in another browser returns `approval` instead: the person there approves or denies. Once approved, the flow's `approved_elsewhere` is true: in the browser that started the flow, ask the person to continue as the flow's `email`, then take the result, once, with `AdvanceFlow`, its `Collect` set to `emailauthnv1.CollectInput_builder{Confirmed: proto.Bool(true)}.Build()`; without the confirmation the call fails with `CONFIRMATION_REQUIRED`. A code and a link from one email share one challenge: using either spends both.

## Sessions

The access token is a short-lived JWT. The refresh token is single use: each refresh returns its replacement, and presenting a spent one revokes the session.

```go
refreshed, err := client.Sessions.RefreshSession(ctx, emailauthnv1.RefreshSessionRequest_builder{
	RefreshToken: proto.String(refreshToken),
}.Build())
if err != nil {
	return err
}
accessToken, refreshToken = refreshed.GetAccessToken(), refreshed.GetRefreshToken()

_, err = client.Sessions.RevokeSession(ctx, emailauthnv1.RevokeSessionRequest_builder{
	RefreshToken: proto.String(refreshToken),
}.Build())
```

A secret key may also revoke by name (`Name: proto.String("projects/…/users/…/sessions/…")`) and call `RevokeUserSessions`, `AuthenticateSession`, `GetSession`, and `ListSessions`.

## Publishable keys

A publishable key (`ea_pk_…`) may call only the four `Flows` methods, `Sessions.RefreshSession`, `Sessions.RevokeSession` by refresh token, and `ProjectConfig.GetProjectConfig`. Every other method, `EMAIL_DELIVERY_RETURNED`, and `skip_session` need a secret key and fail with `SECRET_KEY_REQUIRED`. A request that carries an `Origin` header must come from one of the project's allowed origins, or it fails with `ORIGIN_NOT_ALLOWED`.

## Errors

Every error is a `*connect.Error` carrying a reason. Branch on the reason, not the message.

```go
_, err := client.Flows.AdvanceFlow(ctx, request)
switch emailauthn.ReasonOf(err) {
case emailauthnv1.ErrorReason_ERROR_REASON_CODE_INCORRECT:
	return errors.New("that code is not right")
case emailauthnv1.ErrorReason_ERROR_REASON_CHALLENGE_EXPIRED, emailauthnv1.ErrorReason_ERROR_REASON_CHALLENGE_FAILED:
	return errors.New("ask for a new code")
case emailauthnv1.ErrorReason_ERROR_REASON_FLOW_EXPIRED, emailauthnv1.ErrorReason_ERROR_REASON_FLOW_FAILED:
	return errors.New("start again")
}
```

`ReasonOf` returns `ERROR_REASON_UNSPECIFIED` for a nil error, an error that is not from EmailAuthn, and a reason newer than this version of the SDK. `connect.CodeOf(err)` gives the Connect code.

## Access tokens

Verify an access token locally against the project's published keys. The issuer, `{base URL}/projects/{project}`, is the "Token issuer" on the project's API keys page. Create the verifier once.

```go
verifier, err := emailauthn.NewTokenVerifier(ctx, "https://auth.example.com/api/projects/<project>")
if err != nil {
	return err
}

claims, err := verifier.Verify(r.Context(), accessToken)
if err != nil {
	http.Error(w, "sign in again", http.StatusUnauthorized)
	return
}
userName := emailauthn.UserName(verifier.Project(), claims.Subject)
sessionName := emailauthn.SessionName(verifier.Project(), claims.Subject, claims.SessionID)
```

The verifier accepts RS256, ES256, and EdDSA and nothing else, and checks the signature against the key the token's `kid` names (an RSA key of at least 2048 bits, and one whose `use`, if given, is `sig`), `typ` `at+jwt` (so an ID token is refused), `iss`, `exp`, and that `aud` is the project ID or, for an OpenID Connect session, an array that contains it. A failure wraps `emailauthn.ErrInvalidToken`. `claims` has the registered claims (`Subject`, `Audience`, `ID`, `IssuedAt`, `ExpiresAt`) and `SessionID`, `ClientID`, `AuthTime`, `ACR` (`aal1` or `aal2`), `AMR`, `Scope`, `Email`, `EmailVerified`, `Groups` (group IDs), `ExternalID`, and `Claims` (the user's custom claims).

It fetches `{issuer}/.well-known/jwks.json` once, refreshes it hourly and when a token names an unknown key (at most once every five minutes), and stops when `ctx` ends. `NewTokenVerifier` fails if the issuer is not an http or https URL ending in `/projects/{project}` or if the key set cannot be fetched.

Local verification does not see a revoked session until its access token expires. `client.Sessions.AuthenticateSession` asks the server and does.

## Names

`sub` and `sid` are bare IDs; the API takes `projects/{project}/users/{user}` and `projects/{project}/users/{user}/sessions/{session}`. `emailauthn.UserName(project, user)` and `emailauthn.SessionName(project, user, session)` build them; `emailauthn.ParseUserName(name)` (project, user) and `emailauthn.ParseSessionName(name)` (project, user, session) take them apart and fail on a name the server would refuse.

## Webhooks

Verify the signature over the raw request body before trusting it.

```go
func webhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "unreadable body", http.StatusBadRequest)
		return
	}
	event, err := emailauthn.VerifyWebhook(
		os.Getenv("EMAILAUTHN_WEBHOOK_SECRET"),
		r.Header.Get(emailauthn.WebhookSignatureHeader),
		body,
		emailauthn.DefaultWebhookTolerance,
	)
	if err != nil {
		http.Error(w, "invalid signature", http.StatusBadRequest)
		return
	}
	switch event.GetType() {
	case emailauthnv1.EventType_EVENT_TYPE_USER_CREATED:
		welcome(event.GetUser())
	}
	w.WriteHeader(http.StatusNoContent)
}
```

`VerifyWebhook` checks `EmailAuthn-Signature` (`t=…,v1=…`, HMAC-SHA256 of `{t}.{body}` with the endpoint's secret) in constant time and refuses a timestamp further than the tolerance from now; a zero tolerance means the default five minutes. Of several `v1` values, one match is enough. A failed check is `emailauthn.ErrWebhookSignature`; an empty secret is an error of its own, so an unset variable does not read as a forged webhook. The `EmailAuthn-Event-Id` header (`emailauthn.WebhookEventIDHeader`) is the same on every retry of one event: use it to deduplicate.

## Development

`gen/` is generated from the EmailAuthn Protobuf API (Edition 2024) by `protoc-gen-go` and `protoc-gen-connect-go`; everything else is copied from `clients/go/` in the [EmailAuthn repository](https://github.com/MicahParks/emailauthn) by `clients/generate.sh go`. Change it there, not here.

```sh
go test ./...
EMAILAUTHN_API_KEY=ea_sk_… EMAILAUTHN_BASE_URL=https://auth.example.com/api EMAILAUTHN_ISSUER=https://auth.example.com/api/projects/<project> go test -tags integration ./...
```

## License

Apache-2.0, copyright Hypoxia, LLC. See [LICENSE](LICENSE).
