# node-postgres

A Node HTTP server and a Postgres server, both running inside the rachna VM,
both forwarded to the host.

```sh
cd examples/node-postgres
rachna start                 # boots the VM; declared packages install inside
                             # the guest at first start, the `dev` entrypoint
                             # runs at boot (first boot runs initdb, ~30s)
curl http://127.0.0.1:3000/          # -> {"hello":"from rachna","postgres":"PostgreSQL 16.15"}
psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -c 'SELECT 1'
rachna stop
```

`rachna run dev` re-runs the entrypoint in the foreground, streaming its logs.

Postgres data lives on the VM's persistent volume (`/data`), so it survives
`rachna stop` / `start`. Both ports bind 127.0.0.1 on the host only.
