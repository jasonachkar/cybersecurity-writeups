#!/usr/bin/env bash
# What rotation, expiry and revocation really do, on a disposable PostgreSQL server.
set -euo pipefail
image="postgres:18.4-alpine3.24"
name="research-secret-rotation-$$"
pw() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }
admin="$(pw)"; first="$(pw)"; second="$(pw)"; short="$(pw)"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT

docker run -d --name "$name" --network none -e POSTGRES_PASSWORD="$admin" -e POSTGRES_INITDB_ARGS="--auth-host=scram-sha-256" "$image" >/dev/null
for _ in $(seq 1 60); do docker exec "$name" pg_isready -q -h 127.0.0.1 && break; sleep 0.5; done

root() { docker exec -e PGPASSWORD="$admin" "$name" psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -qtAc "$1"; }
login() { docker exec -e PGPASSWORD="$2" "$name" psql -h 127.0.0.1 -U "$1" -d postgres -qtAc 'select 1' >/dev/null 2>&1; }
passed=0; failed=0
check() { # description, expected (ok|denied), command...
  local claim="$1" expected="$2" actual=denied; shift 2
  "$@" && actual=ok
  if [ "$actual" = "$expected" ]; then passed=$((passed+1)); echo "PASS  $claim"; else failed=$((failed+1)); echo "FAIL  $claim (got $actual)"; fi
}
# A long-lived session that reports, after a delay, whether it can still query.
session() { docker exec -e PGPASSWORD="$2" "$name" psql -h 127.0.0.1 -U "$1" -d postgres -qtA -c 'select pg_sleep(6)' -c "select 'alive'" 2>/dev/null | grep -q alive; }
connected() { for _ in $(seq 1 40); do [ "$(root "select count(*) from pg_stat_activity where usename='$1'")" -gt 0 ] && return 0; sleep 0.1; done; return 1; }

echo "== the test itself can fail"
check "a wrong password is rejected (otherwise every result below is meaningless)" denied login postgres "not-the-password"

echo "== overlapping rotation"
root "create role app_v1 login password '$first'" ; root "create role app_v2 login password '$second'"
check "old credential works before cutover" ok login app_v1 "$first"
check "new credential works while the old one is still valid" ok login app_v2 "$second"

echo "== disabling a credential is not ending its sessions"
session app_v1 "$first" & holder=$!
connected app_v1
root "alter role app_v1 nologin"
check "new logins with the retired credential are refused" denied login app_v1 "$first"
check "the session opened before retirement keeps working" ok wait "$holder"

echo "== revocation has to terminate sessions too"
root "alter role app_v1 login"
session app_v1 "$first" & holder=$!
connected app_v1
root "alter role app_v1 nologin"
root "select pg_terminate_backend(pid) from pg_stat_activity where usename='app_v1'" >/dev/null
check "a terminated session is gone" denied wait "$holder"
check "the replacement credential is unaffected" ok login app_v2 "$second"

echo "== expiry limits new logins only"
root "create role leased login password '$short' valid until '$(date -u -v+4S '+%Y-%m-%d %H:%M:%S+00' 2>/dev/null || date -u -d '+4 seconds' '+%Y-%m-%d %H:%M:%S+00')'"
check "a short lease works before it expires" ok login leased "$short"
session leased "$short" & holder=$!
connected leased
sleep 5
check "after expiry a new login is refused" denied login leased "$short"
check "but the session opened inside the lease is still alive" ok wait "$holder"

echo "== wrong secret"
check "the old password never authenticates the new identity" denied login app_v2 "$first"

echo
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
