#!/bin/sh
# Runs INSIDE the guest (the `dev` entrypoint, started at boot). Starts
# Postgres on TCP 127.0.0.1:5432 and the Node server on 127.0.0.1:3000.
# State lives on /data, the persistent volume, so it survives stop/start.
set -e

# /opt/packages/bin holds symlinks into the nix store, but postgres finds
# its share/ (postgres.bki etc.) relative to its REAL path — and the guest's
# busybox has no readlink. Measured: the merged `initdb` fails with
# "postgres.bki does not exist". So glob the store paths directly.
PG_BIN=$(echo /nix/store/*-postgresql-*/bin)
NODE_BIN=$(echo /nix/store/*-nodejs-slim-*/bin)

mkdir -p /data/run
chown -R postgres:postgres /data

if [ ! -f /data/pgdata/PG_VERSION ]; then
  # A killed initdb leaves a non-empty dir without PG_VERSION; initdb
  # refuses that, so clear it first.
  rm -rf /data/pgdata
  mkdir -p /data/pgdata
  chown postgres:postgres /data/pgdata
  su postgres -c "$PG_BIN/initdb -D /data/pgdata -A trust" >/data/initdb.log 2>&1
  echo PG-INITDB-DONE
fi

# TCP on 127.0.0.1 (not just the unix socket): the port forward relays to
# guest 127.0.0.1:5432, so Postgres must listen there.
su postgres -c "$PG_BIN/postgres -D /data/pgdata -k /data/run -c listen_addresses='127.0.0.1' -p 5432" \
  >/data/postgres.log 2>&1 &

# Wait for ACCEPTING CONNECTIONS, not just a socket: after a restart
# Postgres creates the socket before recovery finishes, and a socket-only
# check lets the app connect into "the database system is starting up".
i=0
until "$PG_BIN/pg_isready" -h 127.0.0.1 -p 5432 -q 2>/dev/null; do
  i=$((i+1))
  if [ "$i" -ge 120 ]; then
    echo PG-FAILED
    tail -5 /data/postgres.log
    exit 1
  fi
  sleep 0.5
done
echo PG-READY

exec "$NODE_BIN/node" /workspace/server.js
