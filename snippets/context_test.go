package snippets

import (
	"context"

	"github.com/MicahParks/emailauthn-go"
	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
)

var (
	ctx            context.Context
	client         *emailauthn.Client
	accessToken    string
	credentialJSON string
)

func welcome(*emailauthnv1.User) {}
