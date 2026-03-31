package service

import (
	"context"
	"testing"
	"time"

	"auth/internal/model"
	"auth/internal/repository"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

// ---- mock repository ----

type mockRepo struct {
	users         map[string]*userRecord // keyed by email
	usersByID     map[uuid.UUID]*userRecord
	refreshTokens map[string]*repository.RefreshTokenRow // keyed by tokenHash
}

type userRecord struct {
	id           uuid.UUID
	email        string
	passwordHash string
	role         model.Role
	createdAt    time.Time
	updatedAt    time.Time
}

func newMockRepo() *mockRepo {
	return &mockRepo{
		users:         make(map[string]*userRecord),
		usersByID:     make(map[uuid.UUID]*userRecord),
		refreshTokens: make(map[string]*repository.RefreshTokenRow),
	}
}

func (m *mockRepo) CreateUser(_ context.Context, email, passwordHash string, role model.Role) (*model.User, error) {
	if _, exists := m.users[email]; exists {
		return nil, &duplicateError{}
	}
	now := time.Now()
	rec := &userRecord{
		id:           uuid.New(),
		email:        email,
		passwordHash: passwordHash,
		role:         role,
		createdAt:    now,
		updatedAt:    now,
	}
	m.users[email] = rec
	m.usersByID[rec.id] = rec
	return &model.User{ID: rec.id, Email: rec.email, Role: rec.role, CreatedAt: rec.createdAt, UpdatedAt: rec.updatedAt}, nil
}

func (m *mockRepo) GetUserByEmail(_ context.Context, email string) (uuid.UUID, string, model.Role, time.Time, time.Time, error) {
	rec, ok := m.users[email]
	if !ok {
		return uuid.UUID{}, "", "", time.Time{}, time.Time{}, repository.ErrNotFound
	}
	return rec.id, rec.passwordHash, rec.role, rec.createdAt, rec.updatedAt, nil
}

func (m *mockRepo) GetUserByID(_ context.Context, id uuid.UUID) (*model.User, error) {
	rec, ok := m.usersByID[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return &model.User{ID: rec.id, Email: rec.email, Role: rec.role, CreatedAt: rec.createdAt, UpdatedAt: rec.updatedAt}, nil
}

func (m *mockRepo) ListUsers(_ context.Context) ([]model.User, error) {
	var users []model.User
	for _, rec := range m.usersByID {
		users = append(users, model.User{ID: rec.id, Email: rec.email, Role: rec.role})
	}
	return users, nil
}

func (m *mockRepo) StoreRefreshToken(_ context.Context, userID uuid.UUID, tokenHash string, expiresAt time.Time) error {
	m.refreshTokens[tokenHash] = &repository.RefreshTokenRow{
		ID:        uuid.New(),
		UserID:    userID,
		ExpiresAt: expiresAt,
		Revoked:   false,
	}
	return nil
}

func (m *mockRepo) GetRefreshToken(_ context.Context, tokenHash string) (*repository.RefreshTokenRow, error) {
	row, ok := m.refreshTokens[tokenHash]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return row, nil
}

func (m *mockRepo) RevokeRefreshToken(_ context.Context, id uuid.UUID) error {
	for _, row := range m.refreshTokens {
		if row.ID == id {
			row.Revoked = true
			return nil
		}
	}
	return nil
}

// duplicateError mimics a postgres unique-violation error.
type duplicateError struct{}

func (e *duplicateError) Error() string { return "duplicate key value violates unique constraint" }

// ---- helpers ----

func newTestService(repo *mockRepo) *Service {
	return New(repo, "test-secret", 15*time.Minute, 7*24*time.Hour)
}

// ---- tests ----

func TestRegister_Success(t *testing.T) {
	svc := newTestService(newMockRepo())
	ctx := context.Background()

	user, err := svc.Register(ctx, &model.RegisterRequest{
		Email:    "alice@example.com",
		Password: "password123",
	})

	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", user.Email)
	assert.Equal(t, model.RoleUser, user.Role)
	assert.NotEqual(t, uuid.Nil, user.ID)
}

func TestRegister_DuplicateEmail(t *testing.T) {
	svc := newTestService(newMockRepo())
	ctx := context.Background()

	req := &model.RegisterRequest{Email: "alice@example.com", Password: "password123"}
	_, err := svc.Register(ctx, req)
	require.NoError(t, err)

	_, err = svc.Register(ctx, req)
	assert.ErrorIs(t, err, ErrUserExists)
}

func TestLogin_Success(t *testing.T) {
	repo := newMockRepo()
	svc := newTestService(repo)
	ctx := context.Background()

	_, err := svc.Register(ctx, &model.RegisterRequest{
		Email:    "bob@example.com",
		Password: "password123",
	})
	require.NoError(t, err)

	pair, err := svc.Login(ctx, &model.LoginRequest{
		Email:    "bob@example.com",
		Password: "password123",
	})

	require.NoError(t, err)
	assert.NotEmpty(t, pair.AccessToken)
	assert.NotEmpty(t, pair.RefreshToken)
}

func TestLogin_WrongPassword(t *testing.T) {
	svc := newTestService(newMockRepo())
	ctx := context.Background()

	_, err := svc.Register(ctx, &model.RegisterRequest{
		Email:    "carol@example.com",
		Password: "correctpassword",
	})
	require.NoError(t, err)

	_, err = svc.Login(ctx, &model.LoginRequest{
		Email:    "carol@example.com",
		Password: "wrongpassword",
	})
	assert.ErrorIs(t, err, ErrInvalidCreds)
}

func TestRefresh_Success(t *testing.T) {
	repo := newMockRepo()
	svc := newTestService(repo)
	ctx := context.Background()

	_, err := svc.Register(ctx, &model.RegisterRequest{Email: "dave@example.com", Password: "password123"})
	require.NoError(t, err)

	pair, err := svc.Login(ctx, &model.LoginRequest{Email: "dave@example.com", Password: "password123"})
	require.NoError(t, err)

	newPair, err := svc.Refresh(ctx, pair.RefreshToken)
	require.NoError(t, err)
	assert.NotEmpty(t, newPair.AccessToken)
	assert.NotEmpty(t, newPair.RefreshToken)
	assert.NotEqual(t, pair.RefreshToken, newPair.RefreshToken)
}

func TestRefresh_RevokedToken(t *testing.T) {
	repo := newMockRepo()
	svc := newTestService(repo)
	ctx := context.Background()

	_, err := svc.Register(ctx, &model.RegisterRequest{Email: "eve@example.com", Password: "password123"})
	require.NoError(t, err)

	pair, err := svc.Login(ctx, &model.LoginRequest{Email: "eve@example.com", Password: "password123"})
	require.NoError(t, err)

	// First refresh revokes the original token.
	_, err = svc.Refresh(ctx, pair.RefreshToken)
	require.NoError(t, err)

	// Second refresh with the same token must fail.
	_, err = svc.Refresh(ctx, pair.RefreshToken)
	assert.ErrorIs(t, err, ErrInvalidToken)
}

func TestRefresh_ExpiredToken(t *testing.T) {
	repo := newMockRepo()
	svc := newTestService(repo)
	ctx := context.Background()

	_, err := svc.Register(ctx, &model.RegisterRequest{Email: "frank@example.com", Password: "password123"})
	require.NoError(t, err)

	userID := repo.users["frank@example.com"].id

	// Manually insert an already-expired refresh token.
	rawToken := "expired-token-value"
	tokenHash := hashToken(rawToken)
	repo.refreshTokens[tokenHash] = &repository.RefreshTokenRow{
		ID:        uuid.New(),
		UserID:    userID,
		ExpiresAt: time.Now().Add(-1 * time.Hour), // already expired
		Revoked:   false,
	}

	_, err = svc.Refresh(ctx, rawToken)
	assert.ErrorIs(t, err, ErrInvalidToken)
}

// Ensure bcrypt hashing works as expected (sanity check).
func TestBcryptRoundTrip(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.DefaultCost)
	require.NoError(t, err)
	assert.NoError(t, bcrypt.CompareHashAndPassword(hash, []byte("secret")))
	assert.Error(t, bcrypt.CompareHashAndPassword(hash, []byte("wrong")))
}
