package auth

import (
	"context"
	"errors"

	"github.com/codex2api/database"
)

func (s *Store) NextSIWCUnknownSession(ctx context.Context, scope string, limit int, credentials ...string) (database.SIWCUnknownSession, error) {
	if s == nil || s.db == nil {
		return database.SIWCUnknownSession{}, errors.New("session identity storage is unavailable")
	}
	return s.db.NextSIWCConvergedSession(ctx, scope, limit, credentials...)
}
