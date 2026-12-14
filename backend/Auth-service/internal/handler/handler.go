package handler

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	v1 "github.com/Treeesk/MilesAndUs/backend/Auth-service/gen/auth/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Интерфейс представляющий сервис с бизнес логикой
type AuthServise interface {
	ValidateSession(ctx context.Context, session_id string) (UserId string, CookieExpires time.Time, err error) // Верификация по куки
	LoginWithTelegram(ctx context.Context, initdata string) (UserId string, err error)                          // Верификация по данным, возврат куки
}

// Хэндлер обрабатывающий вызовы
type Handler struct {
	v1.UnimplementedAuthServiceServer
	service AuthServise
}

func NewHandler(auth AuthServise) *Handler {
	return &Handler{service: auth}
}

// Реализация ValidateSession
func (h *Handler) ValidateSession(ctx context.Context, req *emptypb.Empty) (*v1.IdResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	cookies, err := http.ParseCookie(strings.Join(md.Get("cookie"), "; "))
	// Ошибка парсинга Куки
	if err != nil {
		slog.Info("user has invalid cookie")
		return nil, status.Error(codes.Unauthenticated, "invalid cookie")
	}
	var sessionСookie *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == "session_id" {
			sessionСookie = cookie
			break
		}
	}
	if sessionСookie == nil || sessionСookie.Value == "" {
		slog.Info("user has invalid cookie")
		return nil, status.Error(codes.Unauthenticated, "session cookie is missing or empty")
	}
	workctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	id, CookieExpires, err := h.service.ValidateSession(workctx, sessionСookie.Value)
	if err != nil {
		// очищать куки в случае ошибки аутентификации
		// ошибки из service и repos
	}
	sessionСookie.Expires = CookieExpires
	return &v1.IdResponse{UserId: id}, nil
}

// Реализация LoginWithTelegram
func (h *Handler) LoginWithTelegram(ctx context.Context, req *v1.LoginWithTelegramRequest) (*v1.SessionResponse, error) {

}
