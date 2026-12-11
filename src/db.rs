//! Read-only access to MySQL, PostgreSQL and SQLite through pure-Rust drivers
//! (no client libraries), returning rows the way PDO's FETCH_ASSOC did.

use crate::config::Connection;
use crate::ssh;
use serde_json::{Map, Number, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

pub type Row = Map<String, Value>;

/// Statement keywords allowed to run through `query()`. Read-only by design:
/// this CLI exists to let an LLM inspect a database, not mutate it.
const READ_ONLY_KEYWORDS: [&str; 7] = [
    "select", "show", "describe", "desc", "explain", "with", "pragma",
];

pub enum Db {
    Mysql(mysql::Conn),
    Pgsql(postgres::Client),
    Sqlite(rusqlite::Connection),
}

/// A read-only statement was refused (reported as an error line, exit 1).
#[derive(Debug)]
pub struct Unsafe(pub String);

/// Connect to the profile's database, through its SSH tunnel when it has one
/// (keep the returned tunnel alive while the connection is used).
pub fn connect(connection: &Connection) -> Result<(Db, Option<ssh::Tunnel>), String> {
    let tunnel = match connection.ssh_host {
        Some(_) => Some(ssh::open(connection)?),
        None => None,
    };
    let (host, port) = match &tunnel {
        Some(t) => (Some("127.0.0.1".to_string()), Some(i64::from(t.port))),
        None => (connection.host.clone(), connection.port),
    };
    let host = host.filter(|h| !h.is_empty());
    let database = Some(connection.database.clone()).filter(|d| !d.is_empty());
    let ssl_mode = ssl_mode(connection)?;
    let db = match connection.driver.as_str() {
        "mysql" => {
            let ssl = match ssl_mode {
                // ponytail: the mysql crate has no opportunistic TLS, so prefer
                // stays plain like before. Ceiling: verify-full through an SSH
                // tunnel checks the name against 127.0.0.1; use verify-ca there.
                None | Some("disable" | "prefer") => None,
                Some(mode) => Some(
                    mysql::SslOpts::default()
                        .with_root_cert_path(connection.ssl_ca.clone().map(PathBuf::from))
                        .with_client_identity(client_files(connection)?.map(|(cert, key)| {
                            mysql::ClientIdentity::new(PathBuf::from(cert), PathBuf::from(key))
                        }))
                        .with_danger_accept_invalid_certs(mode == "require")
                        .with_danger_skip_domain_validation(mode == "verify-ca"),
                ),
            };
            let opts = mysql::OptsBuilder::new()
                .ssl_opts(ssl)
                .ip_or_hostname(host.or(Some("localhost".into())))
                .tcp_port(port.unwrap_or(3306) as u16)
                .db_name(database)
                .user(connection.username.clone())
                .pass(connection.password.clone())
                .prefer_socket(false)
                .init(vec!["SET NAMES utf8mb4"]);
            Db::Mysql(mysql::Conn::new(opts).map_err(mysql_error)?)
        }
        "pgsql" => {
            let mut config = postgres::Config::new();
            config
                .host(host.as_deref().unwrap_or("localhost"))
                .port(port.unwrap_or(5432) as u16);
            if let Some(db) = &database {
                config.dbname(db);
            }
            if let Some(user) = &connection.username {
                config.user(user);
            }
            if let Some(password) = &connection.password {
                config.password(password);
            }
            config.ssl_mode(match ssl_mode {
                None | Some("prefer") => postgres::config::SslMode::Prefer,
                Some("disable") => postgres::config::SslMode::Disable,
                Some(_) => postgres::config::SslMode::Require,
            });
            // The certificate is checked against the profile's host, not the
            // tunnel's 127.0.0.1.
            let name = connection
                .host
                .as_deref()
                .filter(|h| !h.is_empty())
                .unwrap_or("localhost");
            let tls = pg_tls(connection, ssl_mode.unwrap_or("prefer"), name)?;
            // "db error" alone hides why the server refused (e.g. a missing client cert).
            let client = config
                .connect(tls)
                .map_err(|e| match std::error::Error::source(&e) {
                    Some(cause) => format!("{e}: {cause}"),
                    None => e.to_string(),
                })?;
            Db::Pgsql(client)
        }
        "sqlite" => {
            Db::Sqlite(rusqlite::Connection::open(&connection.database).map_err(|e| e.to_string())?)
        }
        driver => return Err(format!("Unsupported driver: {driver}")),
    };
    Ok((db, tunnel))
}

/// The profile's TLS mode: the one set, else verify-ca with a CA file, require
/// with only a client certificate, or None (the driver's old default).
fn ssl_mode(c: &Connection) -> Result<Option<&str>, String> {
    let mode = match c.ssl_mode.as_deref().filter(|m| !m.is_empty()) {
        Some(m) => Some(m),
        None if c.ssl_ca.is_some() => Some("verify-ca"),
        None if c.ssl_cert.is_some() => Some("require"),
        None => None,
    };
    match mode {
        Some("disable" | "prefer" | "require" | "verify-ca" | "verify-full") | None => Ok(mode),
        Some(m) => Err(format!(
            "Invalid ssl_mode \"{m}\". Use disable, prefer, require, verify-ca or verify-full."
        )),
    }
}

/// The client certificate and key paths, both or neither.
fn client_files(c: &Connection) -> Result<Option<(&str, &str)>, String> {
    match (c.ssl_cert.as_deref(), c.ssl_key.as_deref()) {
        (Some(cert), Some(key)) => Ok(Some((cert, key))),
        (None, None) => Ok(None),
        _ => Err("ssl_cert and ssl_key must be set together.".into()),
    }
}

/// Certificates from a PEM file (several allowed), or the whole file as one DER.
fn load_certs(path: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let fail = |e: &dyn std::fmt::Display| format!("Could not read certificate {path}: {e}");
    let bytes = std::fs::read(path).map_err(|e| fail(&e))?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| fail(&e))?;
    Ok(if certs.is_empty() {
        vec![CertificateDer::from(bytes)]
    } else {
        certs
    })
}

/// TLS for tokio-postgres. prefer/require encrypt without verifying the
/// certificate (prefer is libpq's default, what PDO pgsql did); verify-ca
/// checks the chain against ssl_ca, verify-full also checks `name`.
fn pg_tls(
    c: &Connection,
    mode: &str,
    name: &str,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, String> {
    use rustls::client::WebPkiServerVerifier;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
    use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

    /// WebPKI chain check; `name` None skips the hostname check (verify-ca).
    #[derive(Debug)]
    struct Verify {
        inner: Arc<WebPkiServerVerifier>,
        name: Option<ServerName<'static>>,
    }

    impl ServerCertVerifier for Verify {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            intermediates: &[CertificateDer<'_>],
            server_name: &ServerName<'_>,
            ocsp: &[u8],
            now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            let name = self.name.as_ref().unwrap_or(server_name);
            match self
                .inner
                .verify_server_cert(end_entity, intermediates, name, ocsp, now)
            {
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::NotValidForName
                    | CertificateError::NotValidForNameContext { .. },
                )) if self.name.is_none() => Ok(ServerCertVerified::assertion()),
                result => result,
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    #[derive(Debug)]
    struct Prefer(Arc<rustls::crypto::CryptoProvider>);

    impl ServerCertVerifier for Prefer {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier: Arc<dyn ServerCertVerifier> = match mode {
        "verify-ca" | "verify-full" => {
            let ca = c
                .ssl_ca
                .as_deref()
                .ok_or_else(|| format!("ssl_mode {mode} needs an ssl_ca file."))?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in load_certs(ca)? {
                roots
                    .add(cert)
                    .map_err(|e| format!("Invalid CA certificate {ca}: {e}"))?;
            }
            let inner =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|e| e.to_string())?;
            let name = match mode {
                "verify-full" => Some(
                    ServerName::try_from(name.to_string())
                        .map_err(|e| format!("Invalid host name {name}: {e}"))?,
                ),
                _ => None,
            };
            Arc::new(Verify { inner, name })
        }
        _ => Arc::new(Prefer(provider.clone())),
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let config = match client_files(c)? {
        Some((cert, key)) => {
            let key = PrivateKeyDer::from_pem_file(key)
                .map_err(|e| format!("Could not read private key {key}: {e}"))?;
            builder
                .with_client_auth_cert(load_certs(cert)?, key)
                .map_err(|e| format!("Invalid client certificate: {e}"))?
        }
        None => builder.with_no_client_auth(),
    };
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(config))
}

/// Run one statement and fetch every row, with PDO's native types: integers
/// and floats as numbers, everything else (DECIMAL/NUMERIC, dates, ...) as text.
pub fn fetch_all(db: &mut Db, sql: &str) -> Result<Vec<Row>, String> {
    match db {
        Db::Mysql(conn) => mysql_rows(conn, sql).map_err(mysql_error),
        Db::Pgsql(client) => pg_rows(client, sql).map_err(|e| e.to_string()),
        Db::Sqlite(conn) => sqlite_rows(conn, sql).map_err(|e| e.to_string()),
    }
}

/// Server errors as PDO printed them: `SQLSTATE[42S02] [1146] Table ... doesn't exist`.
fn mysql_error(e: mysql::Error) -> String {
    match e {
        mysql::Error::MySqlError(e) => {
            format!("SQLSTATE[{}] [{}] {}", e.state, e.code, e.message)
        }
        e => e.to_string(),
    }
}

fn number(n: Option<Number>, raw: &str) -> Value {
    n.map_or_else(|| Value::String(raw.to_string()), Value::Number)
}

fn int_or_text(raw: &str) -> Value {
    let n = raw
        .parse::<i64>()
        .map(Number::from)
        .or_else(|_| raw.parse::<u64>().map(Number::from))
        .ok();
    number(n, raw)
}

fn float_or_text(raw: &str) -> Value {
    number(raw.parse::<f64>().ok().and_then(Number::from_f64), raw)
}

fn mysql_rows(conn: &mut mysql::Conn, sql: &str) -> mysql::Result<Vec<Row>> {
    use mysql::consts::ColumnType::*;
    use mysql::prelude::Queryable;
    let mut rows = Vec::new();
    let mut result = conn.query_iter(sql)?;
    while let Some(set) = result.iter() {
        for row in set {
            let row = row?;
            let mut map = Row::new();
            for (i, column) in row.columns_ref().iter().enumerate() {
                let value = match row.as_ref(i) {
                    None | Some(mysql::Value::NULL) => Value::Null,
                    Some(mysql::Value::Bytes(bytes)) => {
                        let text = String::from_utf8_lossy(bytes);
                        match column.column_type() {
                            MYSQL_TYPE_TINY | MYSQL_TYPE_SHORT | MYSQL_TYPE_LONG
                            | MYSQL_TYPE_LONGLONG | MYSQL_TYPE_INT24 | MYSQL_TYPE_YEAR => {
                                int_or_text(&text)
                            }
                            MYSQL_TYPE_FLOAT | MYSQL_TYPE_DOUBLE => float_or_text(&text),
                            _ => Value::String(text.into_owned()),
                        }
                    }
                    Some(mysql::Value::Int(n)) => Value::from(*n),
                    Some(mysql::Value::UInt(n)) => Value::from(*n),
                    Some(mysql::Value::Float(f)) => float_or_text(&f.to_string()),
                    Some(mysql::Value::Double(f)) => float_or_text(&f.to_string()),
                    Some(other) => Value::String(other.as_sql(true).trim_matches('\'').into()),
                };
                map.insert(column.name_str().into_owned(), value);
            }
            rows.push(map);
        }
    }
    Ok(rows)
}

fn pg_rows(client: &mut postgres::Client, sql: &str) -> Result<Vec<Row>, postgres::Error> {
    use postgres::types::Type;
    // Column types from the prepared statement, values as text from the simple
    // protocol: every type reads, and numbers/booleans still come out native.
    let types: Vec<Type> = client
        .prepare(sql)?
        .columns()
        .iter()
        .map(|c| c.type_().clone())
        .collect();
    let mut rows = Vec::new();
    for message in client.simple_query(sql)? {
        let postgres::SimpleQueryMessage::Row(row) = message else {
            continue;
        };
        let mut map = Row::new();
        for (i, column) in row.columns().iter().enumerate() {
            let value = match row.get(i) {
                None => Value::Null,
                Some(text) => match types.get(i) {
                    Some(&Type::INT2 | &Type::INT4 | &Type::INT8 | &Type::OID) => int_or_text(text),
                    Some(&Type::FLOAT4 | &Type::FLOAT8) => float_or_text(text),
                    Some(&Type::BOOL) => Value::Bool(text == "t"),
                    _ => Value::String(text.to_string()),
                },
            };
            map.insert(column.name().to_string(), value);
        }
        rows.push(map);
    }
    Ok(rows)
}

fn sqlite_rows(conn: &rusqlite::Connection, sql: &str) -> rusqlite::Result<Vec<Row>> {
    use rusqlite::types::ValueRef;
    let mut statement = conn.prepare(sql)?;
    let names: Vec<String> = statement.column_names().map(String::from).collect();
    let mut result = statement.query([])?;
    let mut rows = Vec::new();
    while let Some(row) = result.next()? {
        let mut map = Row::new();
        for (i, name) in names.iter().enumerate() {
            let value = match row.get_ref(i)? {
                ValueRef::Null => Value::Null,
                ValueRef::Integer(n) => Value::from(n),
                ValueRef::Real(f) => float_or_text(&f.to_string()),
                ValueRef::Text(t) | ValueRef::Blob(t) => {
                    Value::String(String::from_utf8_lossy(t).into_owned())
                }
            };
            map.insert(name.clone(), value);
        }
        rows.push(map);
    }
    Ok(rows)
}

pub fn tables(db: &mut Db) -> Result<Vec<String>, String> {
    let sql = match db {
        Db::Mysql(_) => "SHOW TABLES",
        Db::Pgsql(_) => {
            "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname = 'public' ORDER BY tablename"
        }
        Db::Sqlite(_) => {
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        }
    };
    Ok(fetch_all(db, sql)?
        .iter()
        .map(|row| {
            row.values()
                .next()
                .map(crate::stringify)
                .unwrap_or_default()
        })
        .collect())
}

pub fn describe(db: &mut Db, table: &str) -> Result<Vec<Row>, String> {
    assert_identifier(table)?;
    let sql = match db {
        Db::Mysql(_) => format!("SHOW COLUMNS FROM `{table}`"),
        // The identifier check above keeps the inlined name safe.
        Db::Pgsql(_) => format!(
            "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_name = '{table}' ORDER BY ordinal_position"
        ),
        Db::Sqlite(_) => format!("PRAGMA table_info({table})"),
    };
    fetch_all(db, &sql)
}

/// Runs a read-only SQL statement. Rejects anything but
/// SELECT/SHOW/DESCRIBE/EXPLAIN/WITH/PRAGMA and stacked statements, and
/// appends a LIMIT when the query doesn't already have one.
pub fn query(db: &mut Db, sql: &str, limit: i64) -> Result<Result<Vec<Row>, Unsafe>, String> {
    let sql = match guard_read_only(sql) {
        Ok(sql) => sql,
        Err(e) => return Ok(Err(e)),
    };
    fetch_all(db, &apply_limit(&sql, limit)).map(Ok)
}

pub fn sample(
    db: &mut Db,
    table: &str,
    column: Option<&str>,
    distinct: bool,
    limit: i64,
) -> Result<Vec<Row>, String> {
    assert_identifier(table)?;
    // ponytail: the PHP version quoted with backticks for every driver, which
    // PostgreSQL rejects; ANSI double quotes there (SQLite takes both).
    let q = |name: &str| match db {
        Db::Mysql(_) => format!("`{name}`"),
        _ => format!("\"{name}\""),
    };
    let select = match column {
        Some(column) => {
            assert_identifier(column)?;
            if distinct {
                format!("DISTINCT {}", q(column))
            } else {
                q(column)
            }
        }
        None => "*".into(),
    };
    let sql = format!("SELECT {select} FROM {} LIMIT {limit}", q(table));
    fetch_all(db, &sql)
}

/// Runs a read-only statement `runs` times and returns timing samples in
/// milliseconds plus the row count. No LIMIT is injected (unlike `query()`)
/// since benchmarking is meant to time the exact statement given.
pub fn benchmark(
    db: &mut Db,
    sql: &str,
    runs: i64,
    warmup: i64,
) -> Result<Result<(Vec<f64>, usize), Unsafe>, String> {
    let sql = match guard_read_only(sql) {
        Ok(sql) => sql,
        Err(e) => return Ok(Err(e)),
    };
    for _ in 0..warmup {
        fetch_all(db, &sql)?;
    }
    let mut times = Vec::new();
    let mut rows = 0;
    for _ in 0..runs {
        let start = Instant::now();
        rows = fetch_all(db, &sql)?.len();
        times.push(start.elapsed().as_nanos() as f64 / 1_000_000.0);
    }
    Ok(Ok((times, rows)))
}

/// PCRE `\s` (no /u).
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

/// PCRE `\w` (no /u).
fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The leading `\w+` of `s`, or all of `s` when it does not start with one
/// (what PHP's `preg_replace('/^(\w+).*/s', '$1', ...)` leaves).
fn first_word(s: &str) -> &str {
    match s.find(|c: char| !is_word(c)) {
        Some(0) => s,
        Some(end) => &s[..end],
        None => s,
    }
}

pub fn guard_read_only(sql: &str) -> Result<String, Unsafe> {
    let trimmed = sql.trim_matches([' ', '\t', '\n', '\r', '\0', '\x0B']);
    let without_semicolon = trimmed.trim_end_matches([';', ' ', '\t', '\n', '\r']);
    if without_semicolon.contains(';') {
        return Err(Unsafe(
            "Only a single statement is allowed (no stacked queries).".into(),
        ));
    }

    // Skip leading -- and /* */ comments.
    let mut stripped = trimmed;
    loop {
        let t = stripped.trim_start_matches(is_space);
        if let Some(rest) = t.strip_prefix("--")
            && let Some(end) = rest.find('\n')
        {
            stripped = &rest[end + 1..];
        } else if let Some(rest) = t.strip_prefix("/*")
            && let Some(end) = rest.find("*/")
        {
            stripped = &rest[end + 2..];
        } else {
            break;
        }
    }
    let stripped = stripped.trim_start_matches(is_space);
    let word = first_word(stripped).to_lowercase();

    if !READ_ONLY_KEYWORDS.contains(&word.as_str()) {
        let got = if word.is_empty() {
            "?".into()
        } else {
            word.to_uppercase()
        };
        return Err(Unsafe(format!(
            "Only read-only statements are allowed (select/show/describe/explain/with/pragma). Got: {got}"
        )));
    }
    Ok(without_semicolon.to_string())
}

fn apply_limit(sql: &str, limit: i64) -> String {
    let word = first_word(sql.trim_start_matches(is_space)).to_lowercase();
    if !matches!(word.as_str(), "select" | "with") {
        return sql.to_string();
    }
    let lower = sql.to_ascii_lowercase();
    let has_limit = lower.match_indices("limit").any(|(i, _)| {
        let before = lower[..i].chars().next_back().is_none_or(|c| !is_word(c));
        let after = lower[i + 5..].chars().next().is_none_or(|c| !is_word(c));
        before && after
    });
    if has_limit {
        sql.to_string()
    } else {
        format!("{sql} LIMIT {limit}")
    }
}

fn assert_identifier(identifier: &str) -> Result<(), String> {
    let mut chars = identifier.chars();
    let valid = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(is_word);
    if valid {
        Ok(())
    } else {
        Err(format!("Invalid identifier: {identifier}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_and_validates_the_tls_mode() {
        let mut c = Connection::new("x", "pgsql");
        assert_eq!(ssl_mode(&c), Ok(None));
        c.ssl_cert = Some("c.pem".into());
        assert_eq!(ssl_mode(&c), Ok(Some("require")));
        c.ssl_ca = Some("ca.pem".into());
        assert_eq!(ssl_mode(&c), Ok(Some("verify-ca")));
        c.ssl_mode = Some("verify-full".into());
        assert_eq!(ssl_mode(&c), Ok(Some("verify-full")));
        c.ssl_mode = Some("strict".into());
        assert!(ssl_mode(&c).is_err());

        // A certificate without its key is refused before connecting.
        assert!(client_files(&c).is_err());
        c.ssl_key = Some("k.pem".into());
        assert_eq!(client_files(&c), Ok(Some(("c.pem", "k.pem"))));
    }

    #[test]
    fn verifying_modes_need_a_ca_file() {
        let c = Connection::new("x", "pgsql");
        let err = pg_tls(&c, "verify-full", "db.example.com").err().unwrap();
        assert!(err.contains("needs an ssl_ca"), "{err}");
        assert!(pg_tls(&c, "require", "db.example.com").is_ok());
    }

    fn users() -> Db {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role TEXT);
             INSERT INTO users (name, role) VALUES ('ana', 'admin'), ('bob', 'user'), ('cid', 'user');",
        )
        .unwrap();
        Db::Sqlite(conn)
    }

    #[test]
    fn lists_tables() {
        assert_eq!(tables(&mut users()).unwrap(), ["users"]);
    }

    #[test]
    fn describes_columns() {
        let names: Vec<Value> = describe(&mut users(), "users")
            .unwrap()
            .into_iter()
            .map(|r| r["name"].clone())
            .collect();
        assert_eq!(names, ["id", "name", "role"]);
    }

    #[test]
    fn runs_a_select_and_appends_a_default_limit_once() {
        let mut db = users();
        assert_eq!(
            query(&mut db, "SELECT * FROM users ORDER BY id", 2)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            query(&mut db, "SELECT * FROM users ORDER BY id LIMIT 1", 100)
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            apply_limit("select 1 as unlimited", 5),
            "select 1 as unlimited LIMIT 5"
        );
        assert_eq!(apply_limit("show tables", 5), "show tables");
    }

    #[test]
    fn rejects_writes_and_stacked_statements() {
        let mut db = users();
        assert!(
            query(&mut db, "UPDATE users SET name = 'x'", 100)
                .unwrap()
                .is_err()
        );
        assert!(
            query(&mut db, "SELECT 1; DROP TABLE users", 100)
                .unwrap()
                .is_err()
        );
        assert!(
            benchmark(&mut db, "UPDATE users SET name = 'x'", 1, 0)
                .unwrap()
                .is_err()
        );
        assert_eq!(
            guard_read_only("/* hi */ -- x\n delete from t")
                .unwrap_err()
                .0,
            "Only read-only statements are allowed (select/show/describe/explain/with/pragma). Got: DELETE"
        );
        assert_eq!(guard_read_only(" select 1 ;; ").unwrap(), "select 1");
    }

    #[test]
    fn samples_distinct_values_of_a_column() {
        let rows = sample(&mut users(), "users", Some("role"), true, 10).unwrap();
        let roles: Vec<Value> = rows.into_iter().map(|r| r["role"].clone()).collect();
        assert_eq!(roles, ["admin", "user"]);
    }

    #[test]
    fn rejects_invalid_identifiers() {
        assert_eq!(
            describe(&mut users(), "users; DROP TABLE users").unwrap_err(),
            "Invalid identifier: users; DROP TABLE users"
        );
    }

    #[test]
    fn times_a_statement_over_n_runs() {
        let (times, rows) = benchmark(&mut users(), "SELECT * FROM users", 3, 1)
            .unwrap()
            .unwrap();
        assert_eq!(times.len(), 3);
        assert_eq!(rows, 3);
    }

    #[test]
    fn keeps_native_types() {
        let rows = fetch_all(&mut users(), "SELECT 1 AS i, 1.5 AS f, NULL AS n, 'x' AS s").unwrap();
        assert_eq!(
            Value::Object(rows[0].clone()),
            serde_json::json!({"i": 1, "f": 1.5, "n": null, "s": "x"})
        );
    }
}
