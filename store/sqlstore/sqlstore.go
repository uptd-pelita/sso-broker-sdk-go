// Package sqlstore keeps SSO sessions in a SQL table through database/sql.
// It works with PostgreSQL, MySQL/MariaDB and SQLite, and with any ORM that
// can hand out its *sql.DB (GORM: db.DB()).
//
//	store, err := sqlstore.New(db, sqlstore.Postgres)
//	if err != nil { ... }
//	if err := store.Migrate(ctx); err != nil { ... } // creates sso_sessions
//	cfg.Store = store
//
// Expired rows are ignored on read. Call Prune from a scheduled job (for
// example once an hour) to delete them.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Dialect selects the SQL syntax.
type Dialect int

const (
	Postgres Dialect = iota + 1
	MySQL            // MySQL 5.7+ and MariaDB 10.3+
	SQLite           // SQLite 3.35+
)

// Store implements ssobroker.Store and ssobroker.TakeStore.
type Store struct {
	db      *sql.DB
	dialect Dialect
	table   string
	now     func() time.Time

	qGet, qSet, qDelete, qTake, qPrune string
}

// Option configures a Store.
type Option func(*Store)

// WithTable sets the table name. Default "sso_sessions".
func WithTable(name string) Option { return func(s *Store) { s.table = name } }

var tablePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

// New returns a store on db. It does not touch the database; call Migrate
// once, or create the table with your own migration tool (see Schema).
func New(db *sql.DB, dialect Dialect, opts ...Option) (*Store, error) {
	s := &Store{db: db, dialect: dialect, table: "sso_sessions", now: time.Now}
	for _, o := range opts {
		o(s)
	}
	if db == nil {
		return nil, errors.New("sqlstore: db is nil")
	}
	if dialect != Postgres && dialect != MySQL && dialect != SQLite {
		return nil, errors.New("sqlstore: unknown dialect")
	}
	if !tablePattern.MatchString(s.table) {
		return nil, fmt.Errorf("sqlstore: invalid table name %q", s.table)
	}
	t := s.table
	s.qGet = s.bind("SELECT data FROM " + t + " WHERE id = ? AND expires_at > ?")
	s.qDelete = s.bind("DELETE FROM " + t + " WHERE id = ?")
	s.qPrune = s.bind("DELETE FROM " + t + " WHERE expires_at <= ?")
	if dialect == MySQL {
		s.qSet = "INSERT INTO " + t + " (id, data, expires_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE data = VALUES(data), expires_at = VALUES(expires_at)"
	} else {
		s.qSet = s.bind("INSERT INTO " + t + " (id, data, expires_at) VALUES (?, ?, ?) ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, expires_at = EXCLUDED.expires_at")
		s.qTake = s.bind("DELETE FROM " + t + " WHERE id = ? AND expires_at > ? RETURNING data")
	}
	return s, nil
}

// bind rewrites "?" placeholders to "$1, $2, ..." for PostgreSQL.
func (s *Store) bind(query string) string {
	if s.dialect != Postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, c := range query {
		if c == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

// Schema returns the CREATE statements for the session table, for use in
// your own migrations.
func (s *Store) Schema() []string {
	t := s.table
	switch s.dialect {
	case MySQL:
		// ascii_bin keeps keys case sensitive; MySQL's default collation is not.
		return []string{"CREATE TABLE IF NOT EXISTS " + t + " (" +
			"id VARCHAR(191) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY, " +
			"data MEDIUMTEXT NOT NULL, " +
			"expires_at BIGINT NOT NULL, " +
			"INDEX " + t + "_expires_at_idx (expires_at))"}
	default:
		return []string{
			"CREATE TABLE IF NOT EXISTS " + t + " (id VARCHAR(191) PRIMARY KEY, data TEXT NOT NULL, expires_at BIGINT NOT NULL)",
			"CREATE INDEX IF NOT EXISTS " + t + "_expires_at_idx ON " + t + " (expires_at)",
		}
	}
}

// Migrate creates the session table when it does not exist.
func (s *Store) Migrate(ctx context.Context) error {
	for _, stmt := range s.Schema() {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlstore: migrate: %w", err)
		}
	}
	return nil
}

// Get returns the value, or nil when the key is missing or expired.
func (s *Store) Get(ctx context.Context, key string) ([]byte, error) {
	return scanData(s.db.QueryRowContext(ctx, s.qGet, key, s.now().UnixMilli()))
}

// Set stores value for ttl. A ttl of zero or less deletes the key.
func (s *Store) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if ttl <= 0 {
		return s.Delete(ctx, key)
	}
	_, err := s.db.ExecContext(ctx, s.qSet, key, string(value), s.now().Add(ttl).UnixMilli())
	return err
}

// Delete removes key.
func (s *Store) Delete(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, s.qDelete, key)
	return err
}

// Take returns the value and deletes it atomically.
func (s *Store) Take(ctx context.Context, key string) ([]byte, error) {
	now := s.now().UnixMilli()
	if s.qTake != "" {
		return scanData(s.db.QueryRowContext(ctx, s.qTake, key, now))
	}
	// MySQL has no DELETE ... RETURNING: lock the row, then delete it.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	data, err := scanData(tx.QueryRowContext(ctx, "SELECT data FROM "+s.table+" WHERE id = ? AND expires_at > ? FOR UPDATE", key, now))
	if err != nil || data == nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, s.qDelete, key); err != nil {
		return nil, err
	}
	return data, tx.Commit()
}

// Prune deletes expired rows and returns how many were removed.
func (s *Store) Prune(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.qPrune, s.now().UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanData(row *sql.Row) ([]byte, error) {
	var data string
	err := row.Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return []byte(data), nil
}
