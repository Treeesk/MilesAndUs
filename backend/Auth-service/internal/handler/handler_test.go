package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	v1 "github.com/Treeesk/MilesAndUs/backend/Auth-service/gen/auth/v1"
	"github.com/Treeesk/MilesAndUs/backend/Auth-service/internal/service"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

type authServiceStub struct {
	login    func(context.Context, string) (service.LoginResult, error)
	validate func(context.Context, string) (string, time.Time, error)
}

func (s authServiceStub) LoginWithTelegram(ctx context.Context, initData string) (service.LoginResult, error) {
	return s.login(ctx, initData)
}

func (s authServiceStub) ValidateSession(ctx context.Context, token string) (string, time.Time, error) {
	return s.validate(ctx, token)
}

// headerStream captures response metadata written through grpc.SetHeader.
type headerStream struct {
	header metadata.MD
}

func (*headerStream) Method() string               { return "" }
func (*headerStream) SendHeader(metadata.MD) error { return nil }
func (*headerStream) SetTrailer(metadata.MD) error { return nil }
func (s *headerStream) SetHeader(md metadata.MD) error {
	s.header = metadata.Join(s.header, md)
	return nil
}

func responseCookie(t *testing.T, stream *headerStream) *http.Cookie {
	t.Helper()
	headers := stream.header.Get("set-cookie")
	if len(headers) != 1 {
		t.Fatalf("want exactly one Set-Cookie header, got %d", len(headers))
	}
	cookie, err := http.ParseSetCookie(headers[0])
	if err != nil {
		t.Fatal(err)
	}
	if cookie.Name != "session_id" || cookie.Path != "/" ||
		!cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("unexpected session cookie attributes: %+v", cookie)
	}
	return cookie
}

func TestLoginWithTelegramSuccess(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)
	stub := authServiceStub{
		login: func(ctx context.Context, initData string) (service.LoginResult, error) {
			if initData != "auth_date=123&hash=abc" {
				t.Fatalf("initData = %q", initData)
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > 3*time.Second {
				t.Fatal("login must have a deadline of at most three seconds")
			}
			return service.LoginResult{
				UserID:       "user-123",
				SessionToken: "session-token",
				ExpiresAt:    expiry,
			}, nil
		},
	}
	stream := &headerStream{}
	ctx := grpc.NewContextWithServerTransportStream(t.Context(), stream)

	response, err := NewHandler(stub).LoginWithTelegram(ctx, &v1.LoginWithTelegramRequest{
		InitData: "auth_date=123&hash=abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	if response.GetUserId() != "user-123" {
		t.Fatalf("user ID = %q, want user-123", response.GetUserId())
	}
	cookie := responseCookie(t, stream)
	if cookie.Value != "session-token" || !cookie.Expires.Equal(expiry) {
		t.Fatal("session cookie contains the wrong token or expiry")
	}
}

func TestLoginWithTelegramErrors(t *testing.T) {
	tests := []struct {
		name       string
		initData   string
		serviceErr error
		wantCode   codes.Code
	}{
		{"missing initData", "", nil, codes.InvalidArgument},
		{"invalid initData", "invalid", fmt.Errorf("login: %w", service.ErrFields), codes.Unauthenticated},
		{"internal error", "data", fmt.Errorf("login: %w", service.InternalErrors), codes.Internal},
		{"repository error", "data", errors.New("database unavailable"), codes.Internal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stub := authServiceStub{
				login: func(context.Context, string) (service.LoginResult, error) {
					if tt.initData == "" {
						t.Fatal("service must not be called for an empty request")
					}
					return service.LoginResult{}, tt.serviceErr
				},
			}
			stream := &headerStream{}
			ctx := grpc.NewContextWithServerTransportStream(t.Context(), stream)
			response, err := NewHandler(stub).LoginWithTelegram(ctx, &v1.LoginWithTelegramRequest{
				InitData: tt.initData,
			})
			if status.Code(err) != tt.wantCode || response != nil {
				t.Fatalf("response = %v, error = %v, want code %s", response, err, tt.wantCode)
			}
			if len(stream.header.Get("set-cookie")) != 0 {
				t.Fatal("failed login returned a session cookie")
			}
		})
	}
}

func TestValidateSessionRejectsInvalidCookie(t *testing.T) {
	for _, cookie := range []string{"", "other=value", "session_id=", "session_id"} {
		t.Run(cookie, func(t *testing.T) {
			ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("cookie", cookie))
			response, err := NewHandler(nil).ValidateSession(ctx, &emptypb.Empty{})
			if status.Code(err) != codes.Unauthenticated || response != nil {
				t.Fatalf("response = %v, error = %v, want Unauthenticated", response, err)
			}
		})
	}
}

func TestValidateSessionCookie(t *testing.T) {
	expiry := time.Now().Add(time.Hour).Truncate(time.Second)

	tests := []struct {
		name       string
		serviceErr error
		wantCode   codes.Code
	}{
		{"active session", nil, codes.OK},
		{"expired session", fmt.Errorf("validate: %w", service.ErrSessionExpires), codes.Unauthenticated},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stub := authServiceStub{
				validate: func(_ context.Context, token string) (string, time.Time, error) {
					if token != "session-token" {
						t.Fatalf("service received incorrect session token: %q", token)
					}
					return "user-123", expiry, tt.serviceErr
				},
			}
			stream := &headerStream{}
			ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("cookie", "other=value", "cookie", "session_id=session-token"))
			ctx = grpc.NewContextWithServerTransportStream(ctx, stream)
			response, err := NewHandler(stub).ValidateSession(ctx, &emptypb.Empty{})
			if status.Code(err) != tt.wantCode {
				t.Fatalf("error = %v, want code %s", err, tt.wantCode)
			}
			cookie := responseCookie(t, stream)
			if tt.serviceErr != nil {
				if response != nil || cookie.MaxAge >= 0 || cookie.Value != "" {
					t.Fatal("expired session cookie was not cleared")
				}
				return
			}
			if response.GetUserId() != "user-123" {
				t.Fatalf("user ID = %q, want user-123", response.GetUserId())
			}
			if cookie.Value != "session-token" || !cookie.Expires.Equal(expiry) {
				t.Fatal("session cookie expiry was not updated")
			}
		})
	}
}
