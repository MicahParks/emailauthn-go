package emailauthn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
)

const (
	WebhookSignatureHeader  = "EmailAuthn-Signature"
	WebhookEventHeader      = "EmailAuthn-Event"
	WebhookEventIDHeader    = "EmailAuthn-Event-Id"
	WebhookDeliveryIDHeader = "EmailAuthn-Delivery-Id"

	DefaultWebhookTolerance = 5 * time.Minute
)

var ErrWebhookSignature = errors.New("webhook signature is invalid")

func VerifyWebhook(secret, signatureHeader string, body []byte, tolerance time.Duration) (*emailauthnv1.Event, error) {
	return verifyWebhook(secret, signatureHeader, body, tolerance, time.Now())
}

func verifyWebhook(secret, signatureHeader string, body []byte, tolerance time.Duration, now time.Time) (*emailauthnv1.Event, error) {
	if secret == "" {
		return nil, errors.New("webhook secret is empty")
	}
	if tolerance <= 0 {
		tolerance = DefaultWebhookTolerance
	}
	var unix string
	var signatures []string
	for part := range strings.SplitSeq(signatureHeader, ",") {
		key, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch key {
		case "t":
			unix = value
		case "v1":
			signatures = append(signatures, value)
		}
	}
	seconds, err := strconv.ParseInt(unix, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: the header has no timestamp", ErrWebhookSignature)
	}
	sent := time.Unix(seconds, 0)
	if now.Sub(sent) > tolerance || sent.Sub(now) > tolerance {
		return nil, fmt.Errorf("%w: the timestamp is outside the tolerance of %s", ErrWebhookSignature, tolerance)
	}
	expected := []byte(signWebhook(secret, sent, body))
	if !slices.ContainsFunc(signatures, func(signature string) bool {
		return hmac.Equal(expected, []byte("t="+unix+",v1="+signature))
	}) {
		return nil, fmt.Errorf("%w: the signature does not match the body", ErrWebhookSignature)
	}
	event := &emailauthnv1.Event{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, event); err != nil {
		return nil, fmt.Errorf("parse webhook event: %w", err)
	}
	return event, nil
}

func signWebhook(secret string, timestamp time.Time, body []byte) string {
	unix := strconv.FormatInt(timestamp.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(unix))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return "t=" + unix + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}
