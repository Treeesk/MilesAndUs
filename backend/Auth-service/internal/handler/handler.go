package handler

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	v1 "github.com/Treeesk/MilesAndUs/backend/Auth-service/gen/auth/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// Интерфейс представляющий сервис с бизнес логикой
type AuthServise interface {
	ValidateSession(ctx context.Context, sessionToken string) (userId string, expiresAt time.Time, err error)             // Верификация по куки
	LoginWithTelegram(ctx context.Context, initdata string) (userId, sessionToken string, expiresAt time.Time, err error) // Верификация по данным, возврат куки
}

// Хэндлер обрабатывающий вызовы
type Handler struct {
	v1.UnimplementedAuthServiceServer
	service AuthServise
}

func NewHandler(auth AuthServise) *Handler {
	return &Handler{service: auth}
}

// Проверка сессии пользователя на валидность
// возвращает id пользователя в случае успеха
func (h *Handler) ValidateSession(ctx context.Context, req *emptypb.Empty) (*v1.IdResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	cookies, err := http.ParseCookie(strings.Join(md.Get("cookie"), "; "))
	// Ошибка парсинга Куки
	if err != nil {
		slog.InfoContext(ctx, "session validation failed", "error", err)
		return nil, status.Error(codes.Unauthenticated, "invalid cookie")
	}
	var sessionCookie *http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == "session_id" {
			sessionCookie = cookie
			break
		}
	}
	if sessionCookie == nil || sessionCookie.Value == "" {
		slog.InfoContext(ctx, "authentication rejected", "reason", "missing session cookie")
		return nil, status.Error(codes.Unauthenticated, "session cookie is missing or empty")
	}
	workctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	id, expiresAt, err := h.service.ValidateSession(workctx, sessionCookie.Value)
	if err != nil {
		// очищать куки в случае ошибки аутентификации
		// ошибки из service и repos
	}
	cookie := &http.Cookie{
		Name:     "session_id",
		Value:    sessionCookie.Value,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
	}
	err = grpc.SetHeader(ctx, metadata.Pairs("set-cookie", cookie.String()))
	if err != nil {
		slog.ErrorContext(ctx, "failed to set session cookie", "error", err)
		return nil, status.Error(codes.Internal, "fail to set cookie")
	}
	return &v1.IdResponse{UserId: id}, nil
}

// Аутентификация или регистрация при помощи initData из телеграмм
// Возвращает id пользователя и куки
func (h *Handler) LoginWithTelegram(ctx context.Context, req *v1.LoginWithTelegramRequest) (*v1.SessionResponse, error) {
	if req.GetInitData() == "" {
		slog.Info("request without initData")
		return nil, status.Error(codes.InvalidArgument, "initData is required")
	}
	workctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	id, session, expiresAt, err := h.service.LoginWithTelegram(workctx, req.GetInitData())
	if err != nil {
		// ошибки service и repos
	}
	cookie := &http.Cookie{
		Name:     "session_id",
		Value:    session,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  expiresAt,
	}
	err = grpc.SetHeader(ctx, metadata.Pairs("set-cookie", cookie.String()))
	if err != nil {
		slog.ErrorContext(ctx, "failed to set session cookie", "error", err)
		return nil, status.Error(codes.Internal, "fail to set cookie")
	}
	return &v1.SessionResponse{UserId: id}, nil
}
