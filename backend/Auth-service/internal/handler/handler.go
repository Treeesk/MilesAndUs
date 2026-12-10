package handler

import "context"

// Интерфейс представляющий сервис с бизнес логикой
type AuthServise interface {
	ValidateSession(ctx context.Context, token string) (UserId string, err error)
}
