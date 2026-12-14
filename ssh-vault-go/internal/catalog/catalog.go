// Package catalog talks to the host's Postgres: the hosted-items catalog,
// the remote-control request queue, the audit log and health checks.
//
// The bash version ran psql with values pasted into the SQL text. The Go
// version uses pgconn (from pgx) with parameterised queries, so no value
// can change a query, and psql no longer needs to be installed. Results
// are returned as text, the same values psql printed, and Table.Format
// lays them out like psql's default aligned output.
package catalog

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// ConnectTimeout matches the bash PGCONNECT_TIMEOUT=2.
const ConnectTimeout = 2 * time.Second

// QueryTimeout bounds every statement so a stuck server can't hang the UI.
const QueryTimeout = 15 * time.Second

// Schema is the bash init_postgres_schema, unchanged for phase 1 so both
// versions share one database.
const Schema = `
CREATE TABLE IF NOT EXISTS vault_users (
    id SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    device_name TEXT DEFAULT 'node',
    pubkey TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    key_epoch INT DEFAULT 1,
    role TEXT DEFAULT 'client',
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS hosted_items (
    id SERIAL PRIMARY KEY,
    owner TEXT NOT NULL,
    item_name TEXT NOT NULL,
    item_path TEXT NOT NULL,
    item_type TEXT DEFAULT 'file',
    encrypted_512 BOOLEAN DEFAULT FALSE,
    key_epoch INT DEFAULT 1,
    size_bytes BIGINT DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS remote_requests (
    id SERIAL PRIMARY KEY,
    requester TEXT NOT NULL,
    session_mode TEXT DEFAULT 'shell',
    command_payload TEXT DEFAULT '',
    status TEXT DEFAULT 'pending',
    output_log TEXT DEFAULT '',
    requested_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS audit_log (
    id SERIAL PRIMARY KEY,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    detail TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);`

// DB is one Postgres connection string. Passwords come from the URI or,
// when it has none, from PasswordFor (the passwords kept inside the vault).
type DB struct {
	URI string
}

// PasswordFor looks up a stored password for a connection. ssh-vault sets
// it to read from the open vault; it returns "" when there is none.
var PasswordFor func(host, port, db, user string) string

func (d DB) connect(ctx context.Context) (*pgconn.PgConn, error) {
	if strings.TrimSpace(d.URI) == "" {
		return nil, errors.New("no Postgres configured")
	}
	cfg, err := pgconn.ParseConfig(d.URI)
	if err != nil {
		return nil, err
	}
	if cfg.Password == "" && PasswordFor != nil {
		port := strconv.Itoa(int(cfg.Port))
		cfg.Password = PasswordFor(cfg.Host, port, cfg.Database, cfg.User)
	}
	if cfg.ConnectTimeout == 0 || cfg.ConnectTimeout > ConnectTimeout {
		cfg.ConnectTimeout = ConnectTimeout
	}
	return pgconn.ConnectConfig(ctx, cfg)
}

// Table is a query result as text.
type Table struct {
	Cols    []string
	Numeric []bool
	Rows    [][]string
	Nulls   [][]bool
}

// numeric type OIDs right-aligned by psql
var numericOID = map[uint32]bool{20: true, 21: true, 23: true, 26: true, 700: true, 701: true, 1700: true, 790: true}

// Query runs one parameterised statement and returns its rows as text.
func (d DB) Query(ctx context.Context, sql string, args ...any) (*Table, error) {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	conn, err := d.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close(context.Background())
	params := make([][]byte, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case nil:
			params[i] = nil
		case string:
			params[i] = []byte(v)
		case bool:
			params[i] = []byte(strconv.FormatBool(v))
		case int:
			params[i] = []byte(strconv.Itoa(v))
		case int64:
			params[i] = []byte(strconv.FormatInt(v, 10))
		default:
			params[i] = []byte(fmt.Sprint(v))
		}
	}
	res := conn.ExecParams(ctx, sql, params, nil, nil, nil).Read()
	if res.Err != nil {
		return nil, res.Err
	}
	t := &Table{}
	for _, fd := range res.FieldDescriptions {
		t.Cols = append(t.Cols, fd.Name)
		t.Numeric = append(t.Numeric, numericOID[fd.DataTypeOID])
	}
	for _, row := range res.Rows {
		vals := make([]string, len(row))
		nulls := make([]bool, len(row))
		for i, v := range row {
			if v == nil {
				nulls[i] = true
				continue
			}
			vals[i] = string(v)
		}
		t.Rows = append(t.Rows, vals)
		t.Nulls = append(t.Nulls, nulls)
	}
	return t, nil
}

// Exec runs one parameterised statement that returns no rows.
func (d DB) Exec(ctx context.Context, sql string, args ...any) error {
	_, err := d.Query(ctx, sql, args...)
	return err
}

// ExecScript runs several statements without parameters (the schema).
func (d DB) ExecScript(ctx context.Context, sql string) error {
	ctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	conn, err := d.connect(ctx)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	_, err = conn.Exec(ctx, sql).ReadAll()
	return err
}

// Ping is `SELECT 1`.
func (d DB) Ping(ctx context.Context) bool {
	t, err := d.Query(ctx, "SELECT 1")
	return err == nil && len(t.Rows) == 1
}

// Value returns the first column of the first row, or "" and false.
func (t *Table) Value() (string, bool) {
	if t == nil || len(t.Rows) == 0 || len(t.Rows[0]) == 0 {
		return "", false
	}
	return t.Rows[0][0], true
}

// InitSchema creates the tables if needed.
func (d DB) InitSchema(ctx context.Context) error { return d.ExecScript(ctx, Schema) }

// Audit writes one audit_log row. Errors are ignored, as in bash.
func (d DB) Audit(ctx context.Context, actor, event, detail string) {
	_ = d.Exec(ctx, "INSERT INTO audit_log (actor, event_type, detail) VALUES ($1, $2, $3)", actor, event, detail)
}

// HostedItem is a row to publish.
type HostedItem struct {
	Owner, Name, Path, Type string
	Encrypted               bool
	Epoch                   int
	Size                    int64
}

// Publish inserts a hosted item.
func (d DB) Publish(ctx context.Context, it HostedItem) error {
	return d.Exec(ctx, `INSERT INTO hosted_items (owner, item_name, item_path, item_type, encrypted_512, key_epoch, size_bytes)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, it.Owner, it.Name, it.Path, it.Type, it.Encrypted, it.Epoch, it.Size)
}

// ListHosted is the catalog listing.
func (d DB) ListHosted(ctx context.Context) (*Table, error) {
	return d.Query(ctx, "SELECT id, owner, item_name, item_type, encrypted_512, key_epoch, size_bytes FROM hosted_items ORDER BY id DESC")
}

// ListMedia lists media items for streaming.
func (d DB) ListMedia(ctx context.Context) (*Table, error) {
	return d.Query(ctx, "SELECT id, item_name, encrypted_512, size_bytes FROM hosted_items WHERE item_type='media' ORDER BY id DESC")
}

// Item returns an item's path and encryption flag.
func (d DB) Item(ctx context.Context, id int64) (path string, encrypted bool, found bool, err error) {
	t, err := d.Query(ctx, "SELECT item_path, encrypted_512 FROM hosted_items WHERE id=$1", id)
	if err != nil {
		return "", false, false, err
	}
	if len(t.Rows) == 0 {
		return "", false, false, nil
	}
	return t.Rows[0][0], t.Rows[0][1] == "t", true, nil
}

// RequestControl queues a remote-control request.
func (d DB) RequestControl(ctx context.Context, requester, mode, payload string) error {
	return d.Exec(ctx, "INSERT INTO remote_requests (requester, session_mode, command_payload, status) VALUES ($1, $2, $3, 'pending')", requester, mode, payload)
}

// ListRequests shows the latest 12 requests.
func (d DB) ListRequests(ctx context.Context) (*Table, error) {
	return d.Query(ctx, "SELECT id, requester, session_mode, command_payload, status, requested_at FROM remote_requests ORDER BY id DESC LIMIT 12")
}

// SetRequest approves or denies a request. It reports whether a row changed.
func (d DB) SetRequest(ctx context.Context, id int64, status string) (bool, error) {
	t, err := d.Query(ctx, "UPDATE remote_requests SET status=$1 WHERE id=$2 RETURNING id", status, id)
	if err != nil {
		return false, err
	}
	return len(t.Rows) > 0, nil
}

// Approved reports whether requester has an approved request for mode.
func (d DB) Approved(ctx context.Context, requester, mode string) (bool, error) {
	t, err := d.Query(ctx, "SELECT count(*) FROM remote_requests WHERE requester=$1 AND session_mode=$2 AND status='approved'", requester, mode)
	if err != nil {
		return false, err
	}
	v, _ := t.Value()
	n, _ := strconv.Atoi(v)
	return n > 0, nil
}

// Backends lists the sessions on the current database.
func (d DB) Backends(ctx context.Context) (*Table, error) {
	return d.Query(ctx, "SELECT pid, usename, client_addr, state, left(query, 45) AS query FROM pg_stat_activity WHERE datname = current_database()")
}

// UpdatePubkey records a re-signed key in vault_users.
func (d DB) UpdatePubkey(ctx context.Context, user, pub string) error {
	return d.Exec(ctx, "UPDATE vault_users SET pubkey=$1 WHERE username=$2", pub, user)
}

func width(s string) int { return utf8.RuneCountInString(s) }

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
}

// Format lays the table out like psql's aligned output, with the
// "(N rows)" footer. Control characters are blanked so stored text can't
// send escapes to the terminal.
func (t *Table) Format() string {
	if t == nil {
		return ""
	}
	n := len(t.Cols)
	w := make([]int, n)
	cols := make([]string, n)
	for i, c := range t.Cols {
		cols[i] = sanitize(c)
		w[i] = width(cols[i])
	}
	rows := make([][]string, len(t.Rows))
	for r, row := range t.Rows {
		rows[r] = make([]string, n)
		for i := range row {
			rows[r][i] = sanitize(row[i])
			if x := width(rows[r][i]); x > w[i] {
				w[i] = x
			}
		}
	}
	var b strings.Builder
	for i, c := range cols {
		if i > 0 {
			b.WriteString("|")
		}
		pad := w[i] - width(c)
		left := pad / 2
		b.WriteString(" " + strings.Repeat(" ", left) + c + strings.Repeat(" ", pad-left) + " ")
	}
	b.WriteString("\n")
	for i := range cols {
		if i > 0 {
			b.WriteString("+")
		}
		b.WriteString(strings.Repeat("-", w[i]+2))
	}
	b.WriteString("\n")
	for _, row := range rows {
		var line strings.Builder
		for i, v := range row {
			if i > 0 {
				line.WriteString("|")
			}
			pad := strings.Repeat(" ", w[i]-width(v))
			if t.Numeric[i] {
				line.WriteString(" " + pad + v + " ")
			} else {
				line.WriteString(" " + v + pad + " ")
			}
		}
		b.WriteString(strings.TrimRight(line.String(), " ") + "\n")
	}
	if len(rows) == 1 {
		b.WriteString("(1 row)\n")
	} else {
		fmt.Fprintf(&b, "(%d rows)\n", len(rows))
	}
	return b.String()
}
