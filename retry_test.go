package emailauthn

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/connect/v2/connectproto"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
	"github.com/MicahParks/emailauthn-go/gen/emailauthn/v1/emailauthnv1connect"
)

type limitedServer struct {
	emailauthnv1connect.UnimplementedFlowServiceHandler
	calls    *atomic.Int32
	failures int32
	reason   string
	delay    *time.Duration
}

func (s limitedServer) CreateFlow(_ context.Context, req *emailauthnv1.CreateFlowRequest) (*emailauthnv1.CreateFlowResponse, error) {
	if s.calls.Add(1) > s.failures {
		return emailauthnv1.CreateFlowResponse_builder{
			Flow: emailauthnv1.Flow_builder{Email: proto.String(req.GetEmail())}.Build(),
		}.Build(), nil
	}
	err := connect.NewError(connect.CodeResourceExhausted, "slow down")
	info, detailErr := connectproto.NewErrorDetail(&errdetails.ErrorInfo{Reason: s.reason, Domain: ErrorDomain})
	if detailErr != nil {
		return nil, detailErr
	}
	err = err.WithDetail(info)
	if s.delay != nil {
		retry, detailErr := connectproto.NewErrorDetail(&errdetails.RetryInfo{RetryDelay: durationpb.New(*s.delay)})
		if detailErr != nil {
			return nil, detailErr
		}
		err = err.WithDetail(retry)
	}
	return nil, err
}

func TestRetries(t *testing.T) {
	short, long := 10*time.Millisecond, time.Hour
	tests := map[string]struct {
		failures  int32
		reason    string
		delay     *time.Duration
		opts      []Option
		wantCalls int32
		wantErr   bool
	}{
		"retried after the delay":          {failures: 2, delay: &short, wantCalls: 3},
		"gives up after two retries":       {failures: 3, delay: &short, wantCalls: 3, wantErr: true},
		"a delay above the cap":            {failures: 1, delay: &long, wantCalls: 1, wantErr: true},
		"no RetryInfo":                     {failures: 1, wantCalls: 1, wantErr: true},
		"another reason":                   {failures: 1, reason: "EMAIL_SEND_FAILED", delay: &short, wantCalls: 1, wantErr: true},
		"turned off":                       {failures: 1, delay: &short, opts: []Option{WithRetries(0, 0)}, wantCalls: 1, wantErr: true},
		"one retry":                        {failures: 2, delay: &short, opts: []Option{WithRetries(1, time.Second)}, wantCalls: 2, wantErr: true},
		"a delay above a lowered cap":      {failures: 1, delay: &short, opts: []Option{WithRetries(2, short/2)}, wantCalls: 1, wantErr: true},
		"a delay exactly at a lowered cap": {failures: 1, delay: &short, opts: []Option{WithRetries(2, short)}, wantCalls: 2},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			reason := test.reason
			if reason == "" {
				reason = "RATE_LIMITED"
			}
			calls := &atomic.Int32{}
			client := limitedClient(t, limitedServer{calls: calls, failures: test.failures, reason: reason, delay: test.delay}, test.opts...)
			created, err := client.Flows.CreateFlow(t.Context(), emailauthnv1.CreateFlowRequest_builder{
				Intent: emailauthnv1.FlowIntent_FLOW_INTENT_SIGN_IN.Enum(),
				Email:  proto.String("ada@example.com"),
			}.Build())
			if got := calls.Load(); got != test.wantCalls {
				t.Errorf("calls = %d, want %d", got, test.wantCalls)
			}
			if test.wantErr {
				if connect.CodeOf(err) != connect.CodeResourceExhausted {
					t.Fatalf("err = %v, want the server's resource_exhausted", err)
				}
				return
			}
			if err != nil || created.GetFlow().GetEmail() != "ada@example.com" {
				t.Fatalf("CreateFlow = %v, %v", created, err)
			}
		})
	}
}

func TestRetryStopsWithTheContext(t *testing.T) {
	delay := time.Second
	calls := &atomic.Int32{}
	client := limitedClient(t, limitedServer{calls: calls, failures: 1, reason: "RATE_LIMITED", delay: &delay})
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := client.Flows.CreateFlow(ctx, emailauthnv1.CreateFlowRequest_builder{Email: proto.String("ada@example.com")}.Build())
	if ReasonOf(err) != emailauthnv1.ErrorReason_ERROR_REASON_RATE_LIMITED || calls.Load() != 1 {
		t.Fatalf("err = %v after %d calls, want the first RATE_LIMITED", err, calls.Load())
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("waited %v after the context ended", elapsed)
	}
}

func limitedClient(t *testing.T, service limitedServer, opts ...Option) *Client {
	t.Helper()
	server := connect.NewServer()
	emailauthnv1connect.RegisterFlowServiceHandler(server, service)
	mux := http.NewServeMux()
	connecthttp.Mount(mux, server)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return NewClient("ea_sk_example", srv.URL, append([]Option{WithHTTPClient(srv.Client())}, opts...)...)
}
