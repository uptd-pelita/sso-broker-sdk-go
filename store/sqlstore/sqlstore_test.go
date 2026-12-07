package sqlstore_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/uptd-pelita/sso-broker-sdk-go/store/sqlstore"
	"github.com/uptd-pelita/sso-broker-sdk-go/store/storetest"
)

func run(t *testing.T, db *sql.DB, dialect sqlstore.Dialect) {
	t.Helper()
	t.Cleanup(func() { db.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := sqlstore.New(db, dialect, sqlstore.WithTable("sso_sessions_test"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS sso_sessions_test"); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate must be repeatable: %v", err)
	}
	storetest.Run(t, func(t *testing.T) storetest.Store { return store })

	// Prune removes only expired rows.
	_ = store.Set(ctx, "prune:hidup", []byte("x"), time.Minute)
	_ = store.Set(ctx, "prune:mati", []byte("x"), time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	if n, err := store.Prune(ctx); err != nil || n < 1 {
		t.Fatalf("Prune = %d, %v", n, err)
	}
	if got, _ := store.Get(ctx, "prune:hidup"); got == nil {
		t.Fatal("Prune removed a live row")
	}
	var left int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sso_sessions_test WHERE id LIKE 'prune:%'").Scan(&left); err != nil || left != 1 {
		t.Fatalf("rows left = %d, %v", left, err)
	}
}

// Always runs, on a temporary SQLite file.
func TestContractSQLite(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "sso.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	run(t, db, sqlstore.SQLite)
}

// Runs when SSO_TEST_POSTGRES_DSN is set, e.g. postgres://user:pass@127.0.0.1:5432/db.
func TestContractPostgres(t *testing.T) {
	dsn := os.Getenv("SSO_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SSO_TEST_POSTGRES_DSN is not set")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	run(t, db, sqlstore.Postgres)
}

// Runs when SSO_TEST_MYSQL_DSN is set, e.g. user:pass@tcp(127.0.0.1:3306)/db.
// SSO_TEST_MARIADB_DSN does the same for MariaDB.
func TestContractMySQL(t *testing.T) {
	for _, name := range []string{"SSO_TEST_MYSQL_DSN", "SSO_TEST_MARIADB_DSN"} {
		t.Run(name, func(t *testing.T) {
			dsn := os.Getenv(name)
			if dsn == "" {
				t.Skip(name + " is not set")
			}
			db, err := sql.Open("mysql", dsn)
			if err != nil {
				t.Fatal(err)
			}
			run(t, db, sqlstore.MySQL)
		})
	}
}

func TestNewValidation(t *testing.T) {
	db, _ := sql.Open("sqlite", ":memory:")
	defer db.Close()
	if _, err := sqlstore.New(db, sqlstore.SQLite, sqlstore.WithTable("sessions; DROP TABLE users")); err == nil {
		t.Fatal("an unsafe table name must be rejected")
	}
	if _, err := sqlstore.New(nil, sqlstore.SQLite); err == nil {
		t.Fatal("a nil db must be rejected")
	}
	if _, err := sqlstore.New(db, 0); err == nil {
		t.Fatal("an unknown dialect must be rejected")
	}
}
