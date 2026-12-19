package emailauthn

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectproto"
	"google.golang.org/genproto/googleapis/rpc/errdetails"

	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
)

const maxRetryJitter = 100 * time.Millisecond

func retryRateLimited(maxRetries int, maxRetryDelay time.Duration) connect.ClientInterceptor {
	return func(next connect.ClientFunc) connect.ClientFunc {
		return func(ctx context.Context, spec connect.Spec) (connect.ClientStream, error) {
			stream, err := next(ctx, spec)
			if err != nil || spec.StreamType != connect.StreamTypeUnary {
				return stream, err
			}
			return &retryStream{ClientStream: stream, ctx: ctx, spec: spec, next: next, retries: maxRetries, maxDelay: maxRetryDelay}, nil
		}
	}
}

type retryStream struct {
	connect.ClientStream
	ctx      context.Context
	spec     connect.Spec
	next     connect.ClientFunc
	request  any
	retries  int
	maxDelay time.Duration
}

func (s *retryStream) Send(msg any) error {
	s.request = msg
	return s.ClientStream.Send(msg)
}

func (s *retryStream) Receive(msg any) error {
	for {
		err := s.ClientStream.Receive(msg)
		delay, ok := rateLimitDelay(err, s.maxDelay)
		if !ok || s.retries <= 0 || !wait(s.ctx, delay+rand.N(maxRetryJitter)) {
			return err
		}
		s.retries--
		_ = s.ClientStream.Close()
		stream, err := s.next(s.ctx, s.spec)
		if err != nil {
			return err
		}
		s.ClientStream = stream
		if err := stream.Send(s.request); err != nil {
			return err
		}
		if err := stream.CloseSend(); err != nil {
			return err
		}
	}
}

func rateLimitDelay(err error, maxDelay time.Duration) (time.Duration, bool) {
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) || connectErr.Code() != connect.CodeResourceExhausted || ReasonOf(err) != emailauthnv1.ErrorReason_ERROR_REASON_RATE_LIMITED {
		return 0, false
	}
	for _, detail := range connectErr.Details() {
		message, valueErr := connectproto.UnmarshalErrorDetail(detail)
		if valueErr != nil {
			continue
		}
		if info, ok := message.(*errdetails.RetryInfo); ok && info.GetRetryDelay() != nil {
			delay := max(info.GetRetryDelay().AsDuration(), 0)
			return delay, delay <= maxDelay
		}
	}
	return 0, false
}

func wait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
