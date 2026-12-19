package emailauthn

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"connectrpc.com/connect/v2/connectproto"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	emailauthnv1 "github.com/MicahParks/emailauthn-go/gen/emailauthn/v1"
	"github.com/MicahParks/emailauthn-go/gen/emailauthn/v1/emailauthnv1connect"
)

type flowServer struct {
	emailauthnv1connect.UnimplementedFlowServiceHandler
	detail *errdetails.ErrorInfo
}

func (s flowServer) CreateFlow(_ context.Context, req *emailauthnv1.CreateFlowRequest) (*emailauthnv1.CreateFlowResponse, error) {
	return emailauthnv1.CreateFlowResponse_builder{
		Flow: emailauthnv1.Flow_builder{
			Name:  proto.String("projects/0195c2de-7c4a-7000-8000-00000000e001/flows/0195c2de-7c4a-7000-8000-00000000f101"),
			Email: proto.String(req.GetEmail()),
		}.Build(),
		FlowToken: proto.String("ea_ft_example"),
	}.Build(), nil
}

func (s flowServer) AdvanceFlow(context.Context, *emailauthnv1.AdvanceFlowRequest) (*emailauthnv1.AdvanceFlowResponse, error) {
	err := connect.NewError(connect.CodeInvalidArgument, "refused")
	if s.detail != nil {
		detail, detailErr := connectproto.NewErrorDetail(s.detail)
		if detailErr != nil {
			return nil, detailErr
		}
		err = err.WithDetail(detail)
	}
	return nil, err
}

func serve(t *testing.T, service flowServer, authorization *string) *httptest.Server {
	t.Helper()
	server := connect.NewServer()
	emailauthnv1connect.RegisterFlowServiceHandler(server, service)
	handler := http.NewServeMux()
	connecthttp.Mount(handler, server)
	mux := http.NewServeMux()
	mux.Handle("/api/", http.StripPrefix("/api", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if authorization != nil {
			*authorization = r.Header.Get("Authorization")
		}
		handler.ServeHTTP(w, r)
	})))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestNewClient(t *testing.T) {
	var authorization string
	srv := serve(t, flowServer{}, &authorization)
	tests := map[string]struct {
		baseURL string
	}{
		"base URL":                     {baseURL: srv.URL + "/api"},
		"base URL with trailing slash": {baseURL: srv.URL + "/api/"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			authorization = ""
			client := NewClient("ea_sk_example", test.baseURL, WithHTTPClient(srv.Client()))
			created, err := client.Flows.CreateFlow(t.Context(), emailauthnv1.CreateFlowRequest_builder{
				Intent: emailauthnv1.FlowIntent_FLOW_INTENT_SIGN_IN.Enum(),
				Email:  proto.String("ada@example.com"),
			}.Build())
			if err != nil {
				t.Fatalf("CreateFlow: %v", err)
			}
			if got := created.GetFlow().GetEmail(); got != "ada@example.com" || created.GetFlowToken() != "ea_ft_example" {
				t.Errorf("flow = %v", created)
			}
			if authorization != "Bearer ea_sk_example" {
				t.Errorf("Authorization = %q", authorization)
			}
		})
	}
}

func TestReasonOf(t *testing.T) {
	tests := map[string]struct {
		detail *errdetails.ErrorInfo
		want   emailauthnv1.ErrorReason
	}{
		"known reason": {
			detail: &errdetails.ErrorInfo{Reason: "CODE_INCORRECT", Domain: ErrorDomain},
			want:   emailauthnv1.ErrorReason_ERROR_REASON_CODE_INCORRECT,
		},
		"reason this version does not know": {
			detail: &errdetails.ErrorInfo{Reason: "FROM_THE_FUTURE", Domain: ErrorDomain},
			want:   emailauthnv1.ErrorReason_ERROR_REASON_UNSPECIFIED,
		},
		"another domain": {
			detail: &errdetails.ErrorInfo{Reason: "CODE_INCORRECT", Domain: "example.com"},
			want:   emailauthnv1.ErrorReason_ERROR_REASON_UNSPECIFIED,
		},
		"no detail": {
			want: emailauthnv1.ErrorReason_ERROR_REASON_UNSPECIFIED,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			srv := serve(t, flowServer{detail: test.detail}, nil)
			client := NewClient("ea_sk_example", srv.URL+"/api", WithHTTPClient(srv.Client()))
			_, err := client.Flows.AdvanceFlow(t.Context(), emailauthnv1.AdvanceFlowRequest_builder{
				Name:      proto.String("projects/0195c2de-7c4a-7000-8000-00000000e001/flows/0195c2de-7c4a-7000-8000-00000000f101"),
				FlowToken: proto.String("ea_ft_example"),
				Input:     emailauthnv1.FlowInput_builder{EmailCode: proto.String("000000")}.Build(),
			}.Build())
			if connect.CodeOf(err) != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, err = %v", connect.CodeOf(err), err)
			}
			if got := ReasonOf(err); got != test.want {
				t.Errorf("ReasonOf = %v, want %v", got, test.want)
			}
		})
	}
	if got := ReasonOf(errors.New("not a Connect error")); got != emailauthnv1.ErrorReason_ERROR_REASON_UNSPECIFIED {
		t.Errorf("ReasonOf(plain error) = %v", got)
	}
	if got := ReasonOf(nil); got != emailauthnv1.ErrorReason_ERROR_REASON_UNSPECIFIED {
		t.Errorf("ReasonOf(nil) = %v", got)
	}
}

func TestNewClientExposesEveryService(t *testing.T) {
	services := 0
	protoregistry.GlobalFiles.RangeFilesByPackage("emailauthn.v1", func(file protoreflect.FileDescriptor) bool {
		services += file.Services().Len()
		return true
	})
	client := reflect.ValueOf(*NewClient("ea_sk_example", "https://auth.example.com/api"))
	if client.NumField() != services {
		t.Fatalf("Client has %d fields, emailauthn.v1 has %d services", client.NumField(), services)
	}
	for i := range client.NumField() {
		if client.Field(i).IsNil() {
			t.Errorf("Client.%s is nil", client.Type().Field(i).Name)
		}
	}
}
