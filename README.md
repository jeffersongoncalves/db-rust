![db-rust](banners/db-rust.png)

# db-rust

Read-only CLI to inspect and query relational databases (MySQL/MariaDB, PostgreSQL, SQLite) through named connection profiles, with table/json/csv output. List tables, describe a table, sample rows, run a read-only query or benchmark one, without hand-rolling a script per database or opening an SSH tunnel by hand. Built to pair with an LLM doing schema exploration.

```console
> db sample shop users --column=role --distinct
+-------+
| role  |
+-------+
| admin |
| user  |
+-------+
```

It replaces [db-cli](https://github.com/jeffersongoncalves/db-cli), the PHP version: same `db` command, same profiles file, no PHP or database client libraries to install, starts in milliseconds.

## Install

**Scoop**

```console
scoop bucket add db-rust https://github.com/jeffersongoncalves/db-rust
scoop install db-rust
```

**winget**

```console
winget install JeffersonGoncalves.DbRust
```

**Cargo**

```console
cargo install jeffersongoncalves-db-rust
```

**Download**: grab the archive for your machine from [Releases](https://github.com/jeffersongoncalves/db-rust/releases) (`x86_64-pc-windows-msvc` for most PCs, `aarch64-pc-windows-msvc` for ARM) and put `db.exe` in a folder on your `PATH`. Linux (static musl) and macOS builds are there too.

Coming from db-cli? Run `composer global remove jeffersongoncalves/db-cli` first so the two `db` commands don't clash. Your saved profiles keep working.

## Connection profiles

Profiles are saved to `~/.db-cli/config.json` (mode `0600` on Unix), the same file db-cli used.

```console
db connections:add            # interactive: name, driver, host, port, database, user, password, SSH tunnel
db connections:list
db connections:remove alfa    # asks first; --force skips the question
```

Every `connections:add` option can be passed on the command line (`--driver=mysql|pgsql|sqlite`, `--host`, `--port`, `--database`, `--username`, `--password`, `--ssh-host`, `--ssh-port`, `--ssh-username`, `--ssh-private-key`, `--docker-container`, `--ssl-mode`, `--ssl-ca`, `--ssl-cert`, `--ssl-key`); add `-n` (`--no-interaction`) to never prompt and take the defaults. For SQLite, `--database` is the file path. For MySQL/PostgreSQL, leave `--database` empty to connect to the server only and pick a database per command with `--database`.

### Import from a connection URL

To import a profile from a connection URL (e.g. TablePlus "Copy as URL"), run `connections:import` without arguments and paste the URL at the masked prompt, which keeps the password out of your shell history and process list. You can also pass the URL as an argument, wrapped in **single quotes**: inside double quotes the shell expands `$...` in the password. The profile name comes from the URL's `?name=` parameter unless you pass one; libpq's `sslmode`, `sslrootcert`, `sslcert` and `sslkey` set the [TLS options](#tls-and-client-certificates); other parameters are ignored. Raw `#`, `@`, `/` and `$` in the password are fine, but a raw `?` after a raw `@` (e.g. `a@b?c`) is not: percent-encode it as `%3F`.

```console
db connections:import            # paste the URL at the prompt (recommended)
db connections:import 'mysql://user:pa$$@host:3306/app?name=BANCO%20-%20Nuvem'
db connections:import 'postgresql://app:secret@10.0.0.5:5432/app' prod --force
```

### Import from a query

When credentials live in another database (e.g. a tenant registry), create profiles straight from a read-only query run on an existing profile with `connections:import-query`. Each row becomes one profile; alias the columns to `name`, `driver`, `host`, `port`, `database`, `username`, `password`, `ssh_host`, `ssh_port`, `ssh_username`, `ssh_private_key`, `docker_container`, `ssl_mode`, `ssl_ca`, `ssl_cert` or `ssl_key`. The credentials go from database to config file without touching the shell, and passwords are never printed. `--name` names the profile when the query returns a single row, `--set=key=value` (repeatable) fills columns the query does not return, the driver defaults to the source's, and existing profiles are skipped unless you pass `--force`.

```console
db connections:import-query registry "SELECT CONCAT(LOWER(code), '-prod') AS name, db_host AS host, db_port AS port, db_name AS `database`, db_user AS username, db_pass AS password FROM tenants"
db connections:import-query registry "SELECT db_host AS host, db_name AS `database` FROM tenants WHERE code = 'ACME'" --name=acme-prod --set=ssh_host=bastion.example.com --set=ssh_username=deploy
```

### SSH tunnel

Pass `--ssh-host`/`--ssh-port`/`--ssh-username`/`--ssh-private-key` (or answer yes to "Connect through an SSH tunnel?"), MySQL/PostgreSQL only. `host`/`port` stay the database's real address as seen from the bastion; `db` opens a local port forward through the system `ssh` client (so your `~/.ssh/config`, agent and keys apply as usual) and tears it down when the command exits. Requires an `ssh` client on `PATH` (Windows 10+ ships one).

```console
db connections:add prod --driver=pgsql --host=127.0.0.1 --port=5432 --username=app --ssh-host=bastion.example.com --ssh-username=deploy --ssh-private-key=~/.ssh/id_ed25519
```

If the database runs in a Docker container with no published port (Coolify, Dokploy, ...), add `--docker-container=<name>`. On every connect `db` runs `docker inspect` over the same SSH connection to get the container's IP and forwards to it instead of `--host`, so the profile keeps working when the container is recreated. If no container has that exact name, the first running container whose name starts with it is used, so a Docker Swarm service name (`<stack>_<service>`) matches its current task. The `docker_gwbridge` IP is preferred (swarm overlay IPs are not reachable from the host); otherwise, on several networks, the first IP is used. The SSH user must be allowed to run `docker` without sudo.

### TLS and client certificates

For servers that require TLS, a trusted CA or a client certificate (mTLS), MySQL and PostgreSQL profiles take:

| Option | Meaning |
|--------|---------|
| `--ssl-mode` | `disable`, `prefer`, `require`, `verify-ca` or `verify-full` (libpq names) |
| `--ssl-ca` | CA certificate file (PEM, several allowed, or DER) the server certificate must chain to |
| `--ssl-cert` / `--ssl-key` | Client certificate and its private key (PEM, PKCS#1, PKCS#8 or SEC1); always given together |

`require` encrypts without checking the server certificate; `verify-ca` checks it chains to `--ssl-ca`; `verify-full` also checks it was issued for the profile's `--host`. Without `--ssl-mode` the mode is `verify-ca` when `--ssl-ca` is set, `require` when only a client certificate is, and otherwise the old default: PostgreSQL `prefer` (TLS when the server offers it, certificate not verified) and MySQL unencrypted (MySQL treats `prefer` the same way). Through an SSH tunnel, PostgreSQL still checks `verify-full` against `--host`, but MySQL checks it against `127.0.0.1`, so use `verify-ca` for MySQL behind a tunnel.

```console
db connections:add acme --driver=pgsql --host=db.acme.com --username=app --ssl-mode=verify-full --ssl-ca=/etc/ssl/acme/ca.pem --ssl-cert=/etc/ssl/acme/client.pem --ssl-key=/etc/ssl/acme/client.key
```

## Commands

### Explore a database

```console
db tables alfa
db describe alfa users
db sample alfa users
db sample alfa users --column=role --distinct --limit=50
```

### `query`: run a read-only query

```console
db query alfa "select id, email from users where active = 1"
db query alfa "select * from orders" --limit=50 --format=json
```

`query` only accepts `SELECT` / `SHOW` / `DESCRIBE` / `EXPLAIN` / `WITH` / `PRAGMA`, rejects stacked statements (`a; b`), and appends a `LIMIT` (default 100) when the query doesn't already have one: this CLI is meant for read-only exploration, including against production databases.

### `benchmark`: time a query

```console
db benchmark alfa "select * from orders where status = 'open'" --runs=20
db benchmark alfa --file=queries.sql --runs=20 --warmup=2 --format=json
```

Runs the statement `--runs` times (plus `--warmup` discarded runs to prime caches) and reports min/avg/median/max in milliseconds, plus the row count. `--file` accepts a `.sql` file with one or more `;`-terminated statements; a `-- label` comment on a statement names it in the output, otherwise statements are labeled `q1`, `q2`, ... Same read-only restriction as `query`.

### `self-update`: update the binary

```console
db self-update           # download the latest release and replace db
db self-update --check   # only check
```

If you installed with Scoop, winget or Cargo, update through them instead so they keep track of the version.

Every read command takes `--database=<name>` to target another database on the same server. Commands can be abbreviated like in the PHP version: `db conn:l`, `db q alfa "select 1"`.

## Output formats

Every read command accepts `--format=table|json|csv` (default `table`). `json` is the format to reach for when piping results to an LLM or another program. Integers and floats come out as numbers, `DECIMAL`/`NUMERIC`, dates and text as strings, like PDO. Colours are on in a terminal; `NO_COLOR=1` (or `--no-ansi`) turns them off.

## Drivers

All three drivers are built in (pure Rust MySQL and PostgreSQL clients, bundled SQLite), so nothing else needs to be installed. TLS is built in too (rustls); see [TLS and client certificates](#tls-and-client-certificates).

## Exit codes

| Code | |
|------|--|
| 0 | success |
| 1 | rejected statement, unknown profile, connection/SSH/SQL error, or a usage error |

## Development

```console
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release      # target/release/db(.exe)
```

Releases: bump `version` in `Cargo.toml`, commit, then push a tag with the same version (`git tag 0.2.0 && git push origin 0.2.0`). The workflow builds every target, publishes the release with all archives, and updates the Scoop manifest.

## License

MIT. See [LICENSE.md](LICENSE.md).
