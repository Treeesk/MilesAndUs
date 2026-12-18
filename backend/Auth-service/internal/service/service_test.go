package service

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

const (
	testBotToken = "123456:test-bot-token"
	testUserJSON = `{"id":123456789,"first_name":"Ivan & Co"}`
)

type repositoryStub struct {
	checkToken        func([32]byte) (time.Time, time.Time, error)
	updateSessionTime func([32]byte, time.Time) (uuid.UUID, error)
	checkUserExists   func(int64) (uuid.UUID, error)
	registerUser      func(LoginUserData) (uuid.UUID, error)
	sessionCreate     func([32]byte, uuid.UUID) (time.Time, error)
}

func (r repositoryStub) CheckToken(_ context.Context, hash [32]byte) (time.Time, time.Time, error) {
	return r.checkToken(hash)
}

func (r repositoryStub) UpdateSessionTime(_ context.Context, hash [32]byte, expiresAt time.Time) (uuid.UUID, error) {
	return r.updateSessionTime(hash, expiresAt)
}

func (r repositoryStub) CheckUserExists(_ context.Context, telegramID int64) (uuid.UUID, error) {
	return r.checkUserExists(telegramID)
}

func (r repositoryStub) RegisterUser(_ context.Context, user LoginUserData) (uuid.UUID, error) {
	return r.registerUser(user)
}

func (r repositoryStub) SessionCreate(_ context.Context, hash [32]byte, userID uuid.UUID) (time.Time, error) {
	return r.sessionCreate(hash, userID)
}

func signedInitData(authDate time.Time, userJSON string) string {
	fields := url.Values{
		"auth_date": {strconv.FormatInt(authDate.Unix(), 10)},
		"query_id":  {"test-query"},
		"signature": {"test-signature"},
		"user":      {userJSON},
	}

	data := fmt.Sprintf("auth_date=%s\nquery_id=%s\nsignature=%s\nuser=%s",
		fields.Get("auth_date"), fields.Get("query_id"), fields.Get("signature"), userJSON)

	keyMAC := hmac.New(sha256.New, []byte("WebAppData"))
	keyMAC.Write([]byte(testBotToken))

	dataMAC := hmac.New(sha256.New, keyMAC.Sum(nil))
	dataMAC.Write([]byte(data))
	fields.Set("hash", hex.EncodeToString(dataMAC.Sum(nil)))

	return fields.Encode()
}

func TestLoginWithTelegram(t *testing.T) {
	for _, registered := range []bool{true, false} {
		name := "new user"
		if registered {
			name = "existing user"
		}

		t.Run(name, func(t *testing.T) {
			userID := uuid.New()
			expiresAt := time.Now().Add(5 * 24 * time.Hour)
			var storedHash [32]byte
			registerCalls := 0
			sessionCalls := 0

			repo := repositoryStub{
				checkUserExists: func(telegramID int64) (uuid.UUID, error) {
					if telegramID != 123456789 {
						t.Fatalf("telegram ID = %d, want 123456789", telegramID)
					}
					if registered {
						return userID, nil
					}
					return uuid.Nil, nil
				},
				registerUser: func(user LoginUserData) (uuid.UUID, error) {
					registerCalls++
					want := LoginUserData{Id: 123456789, First_name: "Ivan & Co"}
					if user != want {
						t.Fatalf("registered user = %+v, want %+v", user, want)
					}
					return userID, nil
				},
				sessionCreate: func(hash [32]byte, id uuid.UUID) (time.Time, error) {
					sessionCalls++
					if id != userID {
						t.Fatalf("session user ID = %s, want %s", id, userID)
					}
					storedHash = hash
					return expiresAt, nil
				},
			}

			result, err := NewService(repo, testBotToken).LoginWithTelegram(t.Context(), signedInitData(time.Now(), testUserJSON))
			if err != nil {
				t.Fatal(err)
			}
			if result.UserID != userID.String() || !result.ExpiresAt.Equal(expiresAt) {
				t.Fatalf("unexpected login result: %+v", result)
			}
			tokenBytes, err := hex.DecodeString(result.SessionToken)
			if err != nil || len(tokenBytes) != 32 {
				t.Fatal("session token must encode 32 random bytes")
			}
			if storedHash != sha256.Sum256([]byte(result.SessionToken)) {
				t.Fatal("stored hash does not match the session token")
			}
			wantRegisterCalls := 1
			if registered {
				wantRegisterCalls = 0
			}
			if registerCalls != wantRegisterCalls || sessionCalls != 1 {
				t.Fatalf("register calls = %d, session calls = %d", registerCalls, sessionCalls)
			}
		})
	}
}

func TestLoginWithTelegramRejectsInvalidInitData(t *testing.T) {
	now := time.Now()
	valid := signedInitData(now, testUserJSON)
	fields, err := url.ParseQuery(valid)
	if err != nil {
		t.Fatal(err)
	}
	fields.Del("hash")

	tests := []struct {
		name     string
		initData string
	}{
		{"missing hash", fields.Encode()},
		{"duplicate hash", valid + "&hash=00"},
		{"duplicate user", valid + "&user=%7B%7D"},
		{"tampered user ID", strings.Replace(valid, "123456789", "987654321", 1)},
		{"expired auth date", signedInitData(now.Add(-6*time.Minute), testUserJSON)},
		{"future auth date", signedInitData(now.Add(time.Minute), testUserJSON)},
		{"malformed user JSON", signedInitData(now, `{"id":`)},
		{"invalid user ID type", signedInitData(now, `{"id":"123456789"}`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Invalid initData must be rejected before any repository access.
			result, err := NewService(nil, testBotToken).LoginWithTelegram(t.Context(), tt.initData)
			if !errors.Is(err, ErrFields) {
				t.Fatalf("error = %v, want ErrFields", err)
			}
			if result != (LoginResult{}) {
				t.Fatal("rejected login returned a session")
			}
		})
	}
}

func TestLoginWithTelegramSessionCreateError(t *testing.T) {
	repo := repositoryStub{
		checkUserExists: func(int64) (uuid.UUID, error) {
			return uuid.New(), nil
		},
		sessionCreate: func([32]byte, uuid.UUID) (time.Time, error) {
			return time.Time{}, errors.New("database unavailable")
		},
	}

	result, err := NewService(repo, testBotToken).LoginWithTelegram(t.Context(), signedInitData(time.Now(), testUserJSON))
	if !errors.Is(err, InternalErrors) {
		t.Fatalf("error = %v, want InternalErrors", err)
	}
	if result != (LoginResult{}) {
		t.Fatal("login returned a session even though persistence failed")
	}
}

func TestValidateSession(t *testing.T) {
	const token = "test-session-token"
	wantHash := sha256.Sum256([]byte(token))
	userID := uuid.New()

	tests := []struct {
		name          string
		absoluteTTL   time.Duration
		inactivityTTL time.Duration
		wantExpired   bool
	}{
		{"extend inactivity", 10 * 24 * time.Hour, time.Hour, false},
		{"cap at absolute expiry", 24 * time.Hour, time.Hour, false},
		{"absolute expiry passed", -time.Minute, time.Hour, true},
		{"inactivity expiry passed", 24 * time.Hour, -time.Minute, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			now := time.Now()
			absoluteExpiry := now.Add(tt.absoluteTTL)
			var updatedExpiry time.Time
			updateCalls := 0
			repo := repositoryStub{
				checkToken: func(hash [32]byte) (time.Time, time.Time, error) {
					if hash != wantHash {
						t.Fatal("CheckToken received the wrong hash")
					}
					return absoluteExpiry, now.Add(tt.inactivityTTL), nil
				},
				updateSessionTime: func(hash [32]byte, expiry time.Time) (uuid.UUID, error) {
					updateCalls++
					if hash != wantHash {
						t.Fatal("UpdateSessionTime received the wrong hash")
					}
					updatedExpiry = expiry
					return userID, nil
				},
			}

			id, expiresAt, err := NewService(repo, testBotToken).ValidateSession(t.Context(), token)
			if tt.wantExpired {
				if !errors.Is(err, ErrSessionExpires) || updateCalls != 0 || id != "" || !expiresAt.IsZero() {
					t.Fatalf("expired session accepted or updated: error = %v, update calls = %d", err, updateCalls)
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}
			if id != userID.String() || updateCalls != 1 || !expiresAt.Equal(updatedExpiry) {
				t.Fatalf("unexpected session result: id = %s, expiry = %s, updates = %d", id, expiresAt, updateCalls)
			}
			if tt.absoluteTTL < 5*24*time.Hour {
				if !expiresAt.Equal(absoluteExpiry) {
					t.Fatalf("expiry = %s, want %s", expiresAt, absoluteExpiry)
				}
			} else if expiresAt.Before(now.Add(5*24*time.Hour)) || expiresAt.After(time.Now().Add(5*24*time.Hour)) {
				t.Fatalf("inactivity expiry = %s, want approximately five days from now", expiresAt)
			}
		})
	}
}
