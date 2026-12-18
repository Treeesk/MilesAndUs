package service

// Бизнес-логика аутентификации и авторизации
import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"crypto/hmac"

	"github.com/google/uuid"
)

var ErrSessionExpires = errors.New("session expired")
var ErrFields = errors.New("error in initData")
var InternalErrors = errors.New("internal error service")

// Интерфейс с подключением к БД и функциями взаимодействия
type Repos interface {
	CheckToken(ctx context.Context, session_hash [32]byte) (time.Time, time.Time, error)
	UpdateSessionTime(ctx context.Context, session_hash [32]byte, inactiv_exp_at time.Time) (uuid.UUID, error)
	CheckUserExists(ctx context.Context, telegram_id int64) (uuid.UUID, error)
	RegisterUser(ctx context.Context, user_data LoginUserData) (uuid.UUID, error)
	SessionCreate(ctx context.Context, token_hash [32]byte, user_id uuid.UUID) (time.Time, error)
}

type authService struct {
	repo             Repos
	bot_token_secret string
}

func NewService(repo Repos, secret string) *authService {
	return &authService{repo: repo,
		bot_token_secret: secret,
	}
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

// Структура содержащая данные пользователя в initData
type LoginUserData struct {
	Id         int64  `json:"id"`
	First_name string `json:"first_name"`
	Last_name  string `json:"last_name"`
}

// Бизнес-логика логина через initData
// Возвращаем сессию, id пользователя и время истечения сессии
func (serv authService) LoginWithTelegram(ctx context.Context, initdata string) (LoginResult, error) {
	fields, err := url.ParseQuery(initdata)
	if err != nil {
		slog.ErrorContext(ctx, "can`t parse query", "error", err)
		return LoginResult{}, fmt.Errorf("%w", InternalErrors)
	}
	if len(fields["hash"]) != 1 {
		slog.InfoContext(ctx, "hash must have 1 value")
		return LoginResult{}, fmt.Errorf("%w in Login", ErrFields)
	}
	received_hash, err := hex.DecodeString(fields.Get("hash")) // Хэш декодированный из hex
	fields.Del("hash")
	if err != nil {
		slog.ErrorContext(ctx, "can`t decode string", "error", err)
		return LoginResult{}, fmt.Errorf("%w in Login", InternalErrors)
	}
	parts := make([]string, 0, len(fields))
	for key, values := range fields {
		if len(values) != 1 {
			slog.InfoContext(ctx, "fields in initData unequel 1")
			return LoginResult{}, fmt.Errorf("%w in Login", ErrFields)
		}
		parts = append(parts, key+"="+values[0])
	}
	sort.Strings(parts)
	dataCheckString := strings.Join(parts, "\n") // превращение в стандартную строку initData

	// проверка hash, который создает telegram
	key := []byte("WebAppData")
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(serv.bot_token_secret))
	secret_key := mac.Sum(nil)
	dataMac := hmac.New(sha256.New, secret_key)
	dataMac.Write([]byte(dataCheckString))
	if hmac.Equal(dataMac.Sum(nil), received_hash) == false {
		// хэши различаются
		slog.InfoContext(ctx, "hashes aren`t equal")
		return LoginResult{}, fmt.Errorf("%w in Login", ErrFields)
	}

	// проверка времени с момента открытия формы
	timestamp, err := strconv.ParseInt(fields.Get("auth_date"), 10, 64)
	if err != nil {
		slog.ErrorContext(ctx, "ParseInt", "error", err)
		return LoginResult{}, fmt.Errorf("%w in Login", InternalErrors)
	}
	age := time.Since(time.Unix(timestamp, 0))
	if age > 5*time.Minute || age < -30*time.Second {
		slog.InfoContext(ctx, "expired or invalid initData")
		return LoginResult{}, fmt.Errorf("%w in Login", ErrFields)
	}

	var data LoginUserData
	err = json.Unmarshal([]byte(fields.Get("user")), &data)
	if err != nil {
		var syntxerr *json.SyntaxError
		var invalidUnmarshError *json.InvalidUnmarshalError
		if errors.As(err, &syntxerr) {
			slog.InfoContext(ctx, "initdata contain a syntax error", "error", err)
			return LoginResult{}, fmt.Errorf("%w in Login", ErrFields)
		}
		if errors.As(err, &invalidUnmarshError) {
			slog.ErrorContext(ctx, "invalid Unamrshal args", "error", err)
			return LoginResult{}, fmt.Errorf("%w in Login", InternalErrors)
		}
		slog.InfoContext(ctx, "initdata contain a error", "error", err)
		return LoginResult{}, fmt.Errorf("%w in Login", ErrFields)
	}
	id, err := serv.repo.CheckUserExists(ctx, data.Id)
	if err != nil {
		// обработка ошибок из бд
		return LoginResult{}, err
	}
	if id == uuid.Nil {
		// пользователь еще не зарегистрирован в нашей базе
		id, err = serv.repo.RegisterUser(ctx, data)
		if err != nil {
			// обработка ошибок бд
			return LoginResult{}, err
		}
	}
	token, hash, err := token_create()
	if err != nil {
		slog.ErrorContext(ctx, "error in token generation", "error", err)
		return LoginResult{}, fmt.Errorf("%w in Login", InternalErrors)
	}
	inactive_expires_at, err := serv.repo.SessionCreate(ctx, hash, id) // создание сессии
	if err != nil {
		// обработка ошибок бд
		return LoginResult{}, fmt.Errorf("%w in Login", InternalErrors)
	}
	return LoginResult{UserID: id.String(), SessionToken: token, ExpiresAt: inactive_expires_at}, nil
}

func token_create() (token string, hash_of_token [32]byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", [32]byte{}, err
	}
	session_token := hex.EncodeToString(b)
	session_hash := sha256.Sum256([]byte(session_token))
	return session_token, session_hash, nil
}
