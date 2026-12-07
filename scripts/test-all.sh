#!/bin/sh
# Runs gofmt, go vet and go test -race in every module of the repository.
# Real databases are tested when these variables are set:
#   SSO_TEST_REDIS_ADDR=127.0.0.1:6379
#   SSO_TEST_POSTGRES_DSN='postgres://user:pass@127.0.0.1:5432/db?sslmode=disable'
#   SSO_TEST_MYSQL_DSN='user:pass@tcp(127.0.0.1:3306)/db'
#   SSO_TEST_MARIADB_DSN='user:pass@tcp(127.0.0.1:3307)/db'
set -e
cd "$(dirname "$0")/.."
status=0
for mod in $(find . -name go.mod -not -path '*/node_modules/*' | sort); do
	dir=$(dirname "$mod")
	echo "== $dir"
	unformatted=$(cd "$dir" && gofmt -l .)
	if [ -n "$unformatted" ]; then
		echo "gofmt needed: $unformatted"
		status=1
	fi
	(cd "$dir" && go vet ./... && go test -race -count=1 ./...) || status=1
done
exit $status
