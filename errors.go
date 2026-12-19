package emailauthn

import (
	"errors"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectproto"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
)

const ErrorDomain = "emailauthn.com"

func ReasonOf(err error) emailauthnv1.ErrorReason {
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) {
		return emailauthnv1.ErrorReason_ERROR_REASON_UNSPECIFIED
	}
	for _, detail := range connectErr.Details() {
		message, valueErr := connectproto.UnmarshalErrorDetail(detail)
		if valueErr != nil {
			continue
		}
		info, ok := message.(*errdetails.ErrorInfo)
		if !ok || info.GetDomain() != ErrorDomain {
			continue
		}
		return emailauthnv1.ErrorReason(emailauthnv1.ErrorReason_value["ERROR_REASON_"+info.GetReason()])
	}
	return emailauthnv1.ErrorReason_ERROR_REASON_UNSPECIFIED
}
