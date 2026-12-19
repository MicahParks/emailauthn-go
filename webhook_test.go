package emailauthn

import (
	"errors"
	"strings"
	"testing"
	"time"

	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
)

func TestVerifyWebhook(t *testing.T) {
	v := loadVectors(t)
	w := v.Webhook
	sent := time.Unix(w.Timestamp, 0)
	unix, signature, _ := strings.Cut(strings.TrimPrefix(w.Header, "t="), ",v1=")
	_, otherSignature, _ := strings.Cut(w.HeaderFromOtherSecret, ",v1=")
	tests := map[string]struct {
		secret    string
		header    string
		body      string
		tolerance time.Duration
		now       time.Time
		invalid   bool
	}{
		"backend vector":                  {secret: w.Secret, header: w.Header, body: w.Body, now: sent},
		"fields in another order":         {secret: w.Secret, header: "v1=" + signature + ", t=" + unix, body: w.Body, now: sent},
		"unknown fields in the header":    {secret: w.Secret, header: w.Header + ",v2=later", body: w.Body, now: sent},
		"a match before another v1":       {secret: w.Secret, header: w.Header + ",v1=" + otherSignature, body: w.Body, now: sent},
		"a match after another v1":        {secret: w.Secret, header: w.HeaderFromOtherSecret + ",v1=" + signature, body: w.Body, now: sent},
		"late within the default":         {secret: w.Secret, header: w.Header, body: w.Body, now: sent.Add(5 * time.Minute)},
		"early within the default":        {secret: w.Secret, header: w.Header, body: w.Body, now: sent.Add(-5 * time.Minute)},
		"late within a wider tolerance":   {secret: w.Secret, header: w.Header, body: w.Body, tolerance: time.Hour, now: sent.Add(30 * time.Minute)},
		"late beyond the default":         {secret: w.Secret, header: w.Header, body: w.Body, now: sent.Add(5*time.Minute + time.Second), invalid: true},
		"early beyond the default":        {secret: w.Secret, header: w.Header, body: w.Body, now: sent.Add(-5*time.Minute - time.Second), invalid: true},
		"late beyond a tighter tolerance": {secret: w.Secret, header: w.Header, body: w.Body, tolerance: time.Minute, now: sent.Add(2 * time.Minute), invalid: true},
		"another secret":                  {secret: "whsec_another_secret", header: w.Header, body: w.Body, now: sent, invalid: true},
		"signed by another secret":        {secret: w.Secret, header: w.HeaderFromOtherSecret, body: w.Body, now: sent, invalid: true},
		"two v1, neither matching":        {secret: w.Secret, header: w.HeaderFromOtherSecret + ",v1=" + signature[:32], body: w.Body, now: sent, invalid: true},
		"changed body":                    {secret: w.Secret, header: w.Header, body: w.Body + " ", now: sent, invalid: true},
		"changed timestamp":               {secret: w.Secret, header: "t=" + unix + "0,v1=" + signature, body: w.Body, now: sent, invalid: true},
		"padded timestamp":                {secret: w.Secret, header: "t=0" + unix + ",v1=" + signature, body: w.Body, now: sent, invalid: true},
		"uppercase signature":             {secret: w.Secret, header: "t=" + unix + ",v1=" + strings.ToUpper(signature), body: w.Body, now: sent, invalid: true},
		"truncated signature":             {secret: w.Secret, header: "t=" + unix + ",v1=" + signature[:32], body: w.Body, now: sent, invalid: true},
		"no signature":                    {secret: w.Secret, header: "t=" + unix, body: w.Body, now: sent, invalid: true},
		"no timestamp":                    {secret: w.Secret, header: "v1=" + signature, body: w.Body, now: sent, invalid: true},
		"empty header":                    {secret: w.Secret, header: "", body: w.Body, now: sent, invalid: true},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			event, err := verifyWebhook(test.secret, test.header, []byte(test.body), test.tolerance, test.now)
			if test.invalid {
				if !errors.Is(err, ErrWebhookSignature) {
					t.Fatalf("err = %v, want ErrWebhookSignature", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("verifyWebhook: %v", err)
			}
			if event.GetType() != emailauthnv1.EventType_EVENT_TYPE_SESSION_CREATED {
				t.Errorf("type = %v", event.GetType())
			}
			if got, want := event.GetUser().GetName(), UserName(v.Project, v.User); got != want || event.GetEndUser() != want {
				t.Errorf("user = %q, end user = %q, want %q", got, event.GetEndUser(), want)
			}
			if got, want := event.GetSession().GetName(), SessionName(v.Project, v.User, v.Session); got != want {
				t.Errorf("session = %q, want %q", got, want)
			}
			if got := event.GetProject(); got != "projects/"+v.Project {
				t.Errorf("project = %q", got)
			}
			if got := event.GetUser().GetMetadata().AsMap()["plan"]; got != "pro" {
				t.Errorf("metadata plan = %v", got)
			}
			if !event.GetCreateTime().AsTime().Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("create time = %v", event.GetCreateTime().AsTime())
			}
		})
	}
}

func TestVerifyWebhookRefusesAnEmptySecret(t *testing.T) {
	body := []byte(`{"name":"events/1"}`)
	event, err := VerifyWebhook("", signWebhook("", time.Now(), body), body, DefaultWebhookTolerance)
	if err == nil || errors.Is(err, ErrWebhookSignature) {
		t.Fatalf("event = %v, err = %v, want an error that is not ErrWebhookSignature", event, err)
	}
}

func TestVerifyWebhookSignsLikeTheBackend(t *testing.T) {
	w := loadVectors(t).Webhook
	if got := signWebhook(w.Secret, time.Unix(w.Timestamp, 0), []byte(w.Body)); got != w.Header {
		t.Errorf("signWebhook = %q, want %q", got, w.Header)
	}
}

func TestVerifyWebhookFromANewerServer(t *testing.T) {
	const secret = "whsec_example"
	now := time.Unix(1767225660, 0)
	body := []byte(`{"name":"events/1","type":"EVENT_TYPE_FROM_THE_FUTURE","futureField":{"a":1},"email":"ada@example.com"}`)
	event, err := verifyWebhook(secret, signWebhook(secret, now, body), body, 0, now)
	if err != nil {
		t.Fatalf("verifyWebhook: %v", err)
	}
	if event.GetType() != emailauthnv1.EventType_EVENT_TYPE_UNSPECIFIED || event.GetEmail() != "ada@example.com" {
		t.Errorf("event = %v", event)
	}
}

func TestVerifyWebhookRejectsABodyThatIsNotAnEvent(t *testing.T) {
	const secret = "whsec_example"
	now := time.Unix(1767225660, 0)
	body := []byte(`not json`)
	_, err := verifyWebhook(secret, signWebhook(secret, now, body), body, 0, now)
	if err == nil || errors.Is(err, ErrWebhookSignature) {
		t.Fatalf("err = %v, want a parse error", err)
	}
}

func TestVerifyWebhookUsesTheClock(t *testing.T) {
	const secret = "whsec_example"
	body := []byte(`{"name":"events/1"}`)
	if _, err := VerifyWebhook(secret, signWebhook(secret, time.Now(), body), body, DefaultWebhookTolerance); err != nil {
		t.Fatalf("VerifyWebhook: %v", err)
	}
	if _, err := VerifyWebhook(secret, signWebhook(secret, time.Now().Add(-time.Hour), body), body, DefaultWebhookTolerance); !errors.Is(err, ErrWebhookSignature) {
		t.Fatalf("err = %v, want ErrWebhookSignature", err)
	}
}
