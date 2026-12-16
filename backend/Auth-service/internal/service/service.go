package service

// Бизнес-логика аутентификации и авторизации
import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
)

var ErrSessionExpires = errors.New("session expired")

// Интерфейс с подключением к БД и функциями взаимодействия
type Repos interface {
	CheckToken(ctx context.Context, session_hash [32]byte) (time.Time, time.Time, error)
	UpdateSessionTime(ctx context.Context, session_hash [32]byte, inactiv_exp_at time.Time) (uuid.UUID, error)
}

type authService struct {
	repo Repos
}

func NewService(repo Repos) *authService {
	return &authService{repo: repo}
}

// Бизнес-логика валидации сессии по токену
// Возвращаем id пользователя и время истечения сессии(inactivity)
func (serv authService) ValidateSession(ctx context.Context, sessionToken string) (userId string, expiresAt time.Time, err error) {
	hash := sha256.Sum256([]byte(sessionToken))
	absolut_exp_at, inactiv_exp_at, err := serv.repo.CheckToken(ctx, hash)
	if err != nil {
		// обработка ошибок взаимодействия с бд, ошибка не найденного хэша, истечения времени выполнения по контексту
		return "", time.Time{}, err
	}
	now := time.Now()
	if !now.Before(absolut_exp_at) || !now.Before(inactiv_exp_at) {
		slog.InfoContext(ctx, "The token has expired")
		return "", time.Time{}, fmt.Errorf("validate session: %w", ErrSessionExpires)
	}
	var new_inactiv_exp time.Time
	if now.Add(time.Hour * 24 * 5).After(absolut_exp_at) {
		new_inactiv_exp = absolut_exp_at
	} else {
		new_inactiv_exp = now.Add(time.Hour * 24 * 5)
	}
	id, err := serv.repo.UpdateSessionTime(ctx, hash, new_inactiv_exp)
	if err != nil {
		// обработка ошибок взаимодействия с бд при обновлении времени сессии
		return "", time.Time{}, err
	}
	return id.String(), new_inactiv_exp, nil
}

// Результат входа пользователя
type LoginResult struct {
	UserID       string
	SessionToken string
	ExpiresAt    time.Time
}

// Бизнес-логика логина через initData
// Возвращаем сессию, id пользотеля и время истечения сессии
func (serv authService) LoginWithTelegram(ctx context.Context, initdata string) (LoginResult, error) {

}
