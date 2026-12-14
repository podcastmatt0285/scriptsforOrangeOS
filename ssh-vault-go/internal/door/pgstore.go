package door

import (
	"context"
	"encoding/base64"
	"strings"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/catalog"
)

// SessionsSchema is the host's session table: one row per open session,
// holding the hole-2 seed sealed under the host's Door 1 passphrase.
const SessionsSchema = `CREATE TABLE IF NOT EXISTS vault_sessions (
    session_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    seed_sealed TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT NOW()
);`

// PGStore keeps hole 2 in the host's own Postgres.
type PGStore struct{ DB catalog.DB }

// Put writes a session's row, creating the table if needed.
func (s PGStore) Put(ctx context.Context, id, mode string, sealed []byte) error {
	if err := s.DB.ExecScript(ctx, SessionsSchema); err != nil {
		return err
	}
	return s.DB.Exec(ctx, `INSERT INTO vault_sessions (session_id, mode, seed_sealed) VALUES ($1, $2, $3)`,
		id, mode, base64.StdEncoding.EncodeToString(sealed))
}

// Get reads a session's sealed seed; ErrHoleGone if the row was deleted.
func (s PGStore) Get(ctx context.Context, id string) ([]byte, error) {
	t, err := s.DB.Query(ctx, `SELECT seed_sealed FROM vault_sessions WHERE session_id = $1`, id)
	if err != nil {
		return nil, err
	}
	v, ok := t.Value()
	if !ok {
		return nil, ErrHoleGone
	}
	return base64.StdEncoding.DecodeString(strings.TrimSpace(v))
}

// Delete removes the row and asks Postgres to clear old row versions.
// VACUUM can't clear the write-ahead log or backups taken meanwhile; the
// seed in them is still sealed under Door 1.
func (s PGStore) Delete(ctx context.Context, id string) error {
	err := s.DB.Exec(ctx, `DELETE FROM vault_sessions WHERE session_id = $1`, id)
	_ = s.DB.ExecScript(ctx, `VACUUM vault_sessions`)
	return err
}

// Live lists the open sessions in the table (for the Security Desk).
func (s PGStore) Live(ctx context.Context) (*catalog.Table, error) {
	return s.DB.Query(ctx, `SELECT session_id, mode, created_at FROM vault_sessions ORDER BY created_at`)
}
