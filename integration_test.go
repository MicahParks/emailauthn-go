//go:build integration

package emailauthn_test

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/MicahParks/emailauthn-go"
	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
)

func TestRoundTrip(t *testing.T) {
	apiKey := os.Getenv("EMAILAUTHN_API_KEY")
	baseURL := os.Getenv("EMAILAUTHN_BASE_URL")
	issuer := os.Getenv("EMAILAUTHN_ISSUER")
	if apiKey == "" || baseURL == "" || issuer == "" {
		t.Skip("EMAILAUTHN_API_KEY (a secret key), EMAILAUTHN_BASE_URL, and EMAILAUTHN_ISSUER are not set")
	}
	ctx := t.Context()
	client := emailauthn.NewClient(apiKey, baseURL)
	verifier, err := emailauthn.NewTokenVerifier(ctx, issuer)
	if err != nil {
		t.Fatalf("NewTokenVerifier: %v", err)
	}
	email := "sdk-go-" + strings.ToLower(rand.Text()[:12]) + "@example.com"

	created := createReturnedFlow(ctx, t, client, email)
	wrong := "000000"
	if created.GetCode() == wrong {
		wrong = "000001"
	}
	_, err = client.Flows.AdvanceFlow(ctx, emailauthnv1.AdvanceFlowRequest_builder{
		Name:      proto.String(created.GetFlow().GetName()),
		FlowToken: proto.String(created.GetFlowToken()),
		Input:     emailauthnv1.FlowInput_builder{EmailCode: proto.String(wrong)}.Build(),
	}.Build())
	if got := emailauthn.ReasonOf(err); got != emailauthnv1.ErrorReason_ERROR_REASON_CODE_INCORRECT {
		t.Fatalf("wrong code: reason = %v, err = %v", got, err)
	}
	advanced, err := client.Flows.AdvanceFlow(ctx, emailauthnv1.AdvanceFlowRequest_builder{
		Name:      proto.String(created.GetFlow().GetName()),
		FlowToken: proto.String(created.GetFlowToken()),
		Input:     emailauthnv1.FlowInput_builder{EmailCode: proto.String(created.GetCode())}.Build(),
	}.Build())
	if err != nil {
		t.Fatalf("AdvanceFlow: %v", err)
	}
	result := advanced.GetResult()
	if result == nil {
		t.Fatalf("the flow did not complete after the code: step %v; the test project must allow sign-in by email alone", advanced.GetFlow().GetStep())
	}
	if !result.GetUserCreated() || result.GetUser().GetEmail() != email {
		t.Errorf("user = %v, created = %v", result.GetUser(), result.GetUserCreated())
	}
	claims, err := verifier.Verify(ctx, result.GetAccessToken())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if emailauthn.UserName(verifier.Project(), claims.Subject) != result.GetUser().GetName() || claims.Email != email || !claims.EmailVerified {
		t.Errorf("claims = %+v", claims)
	}
	if got, want := emailauthn.SessionName(verifier.Project(), claims.Subject, claims.SessionID), result.GetSession().GetName(); got != want {
		t.Errorf("session = %q, want %q", got, want)
	}
	if project, user, session, err := emailauthn.ParseSessionName(result.GetSession().GetName()); err != nil || project != verifier.Project() || user != claims.Subject || session != claims.SessionID {
		t.Errorf("ParseSessionName(%q) = %q, %q, %q, %v", result.GetSession().GetName(), project, user, session, err)
	}

	refreshed, err := client.Sessions.RefreshSession(ctx, emailauthnv1.RefreshSessionRequest_builder{
		RefreshToken: proto.String(result.GetRefreshToken()),
	}.Build())
	if err != nil {
		t.Fatalf("RefreshSession: %v", err)
	}
	if refreshed.GetRefreshToken() == result.GetRefreshToken() {
		t.Error("the refresh token did not rotate")
	}
	if _, err := verifier.Verify(ctx, refreshed.GetAccessToken()); err != nil {
		t.Fatalf("Verify after refresh: %v", err)
	}

	revoked, err := client.Sessions.RevokeSession(ctx, emailauthnv1.RevokeSessionRequest_builder{
		RefreshToken: proto.String(refreshed.GetRefreshToken()),
	}.Build())
	if err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	if !revoked.GetSession().HasRevokeTime() {
		t.Error("the revoked session has no revoke time")
	}
	_, err = client.Sessions.RefreshSession(ctx, emailauthnv1.RefreshSessionRequest_builder{
		RefreshToken: proto.String(refreshed.GetRefreshToken()),
	}.Build())
	if got := emailauthn.ReasonOf(err); got != emailauthnv1.ErrorReason_ERROR_REASON_SESSION_REVOKED {
		t.Errorf("refresh after revoke: reason = %v, err = %v", got, err)
	}

	linked := createReturnedFlow(ctx, t, client, email)
	if linked.GetLink() == "" {
		t.Log("the project has no redirect URI, so there is no link to verify")
	} else {
		link, err := url.Parse(linked.GetLink())
		if err != nil {
			t.Fatalf("parse link: %v", err)
		}
		byLink, err := client.Flows.VerifyEmailLink(ctx, emailauthnv1.VerifyEmailLinkRequest_builder{
			LinkToken: proto.String(link.Query().Get("token")),
			Flow:      proto.String(linked.GetFlow().GetName()),
		}.Build())
		if err != nil {
			t.Fatalf("VerifyEmailLink: %v", err)
		}
		if byLink.GetResult().GetUserCreated() || byLink.GetResult().GetUser().GetName() != result.GetUser().GetName() {
			t.Errorf("link result = %v", byLink.GetResult())
		}
	}

	if publishable := os.Getenv("EMAILAUTHN_PUBLISHABLE_KEY"); publishable != "" {
		_, err := emailauthn.NewClient(publishable, baseURL).Users.GetUser(ctx, emailauthnv1.GetUserRequest_builder{
			Name: proto.String(result.GetUser().GetName()),
		}.Build())
		if got := emailauthn.ReasonOf(err); got != emailauthnv1.ErrorReason_ERROR_REASON_SECRET_KEY_REQUIRED {
			t.Errorf("publishable key: reason = %v, err = %v", got, err)
		}
	}
}

func createReturnedFlow(ctx context.Context, t *testing.T, client *emailauthn.Client, email string) *emailauthnv1.CreateFlowResponse {
	t.Helper()
	created, err := client.Flows.CreateFlow(ctx, emailauthnv1.CreateFlowRequest_builder{
		Intent: emailauthnv1.FlowIntent_FLOW_INTENT_SIGN_IN.Enum(),
		Email:  proto.String(email),
		SendEmail: emailauthnv1.SendEmailInput_builder{
			Delivery: emailauthnv1.EmailDelivery_EMAIL_DELIVERY_RETURNED.Enum(),
		}.Build(),
	}.Build())
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	if created.GetCode() == "" {
		t.Fatalf("CreateFlow returned no code: step %v", created.GetFlow().GetStep())
	}
	return created
}
