//! Connection profiles in `~/.db-cli/config.json`, the same file (and format)
//! the PHP db-cli wrote, so existing profiles keep working.

use crate::{php_int, php_json_pretty, php_trim};
use serde_json::{Map, Value};
use std::path::PathBuf;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Connection {
    pub name: String,
    pub driver: String,
    pub host: Option<String>,
    pub port: Option<i64>,
    pub database: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub ssh_host: Option<String>,
    pub ssh_port: Option<i64>,
    pub ssh_username: Option<String>,
    pub ssh_private_key: Option<String>,
    pub docker_container: Option<String>,
    /// libpq names: disable, prefer, require, verify-ca, verify-full.
    pub ssl_mode: Option<String>,
    /// CA certificate file (PEM or DER) the server certificate must chain to.
    pub ssl_ca: Option<String>,
    /// Client certificate (PEM) and its private key, for servers that require mTLS.
    pub ssl_cert: Option<String>,
    pub ssl_key: Option<String>,
}

impl Connection {
    pub fn new(name: &str, driver: &str) -> Self {
        Self {
            name: name.into(),
            driver: driver.into(),
            ..Default::default()
        }
    }

    /// `Connection::fromArray()`: PHP `(string)` / `(int)` casts of the stored values.
    pub fn from_value(name: &str, data: &Value) -> Self {
        let get = |k: &str| data.get(k).filter(|v| !v.is_null());
        let string = |k: &str| get(k).map(php_string);
        let int = |k: &str| get(k).map(int_value);
        Self {
            name: name.into(),
            driver: string("driver").unwrap_or_else(|| "mysql".into()),
            host: string("host"),
            port: int("port"),
            database: string("database").unwrap_or_default(),
            username: string("username"),
            password: string("password"),
            ssh_host: string("ssh_host"),
            ssh_port: int("ssh_port"),
            ssh_username: string("ssh_username"),
            ssh_private_key: string("ssh_private_key"),
            docker_container: string("docker_container"),
            ssl_mode: string("ssl_mode"),
            ssl_ca: string("ssl_ca"),
            ssl_cert: string("ssl_cert"),
            ssl_key: string("ssl_key"),
        }
    }

    fn to_value(&self) -> Value {
        let opt = |v: &Option<String>| v.clone().map_or(Value::Null, Value::String);
        let int = |v: Option<i64>| v.map_or(Value::Null, Value::from);
        let mut m = Map::new();
        m.insert("driver".into(), self.driver.clone().into());
        m.insert("host".into(), opt(&self.host));
        m.insert("port".into(), int(self.port));
        m.insert("database".into(), self.database.clone().into());
        m.insert("username".into(), opt(&self.username));
        m.insert("password".into(), opt(&self.password));
        m.insert("ssh_host".into(), opt(&self.ssh_host));
        m.insert("ssh_port".into(), int(self.ssh_port));
        m.insert("ssh_username".into(), opt(&self.ssh_username));
        m.insert("ssh_private_key".into(), opt(&self.ssh_private_key));
        m.insert("docker_container".into(), opt(&self.docker_container));
        // Only when set, so profiles without TLS keep the PHP-era shape.
        for (key, value) in [
            ("ssl_mode", &self.ssl_mode),
            ("ssl_ca", &self.ssl_ca),
            ("ssl_cert", &self.ssl_cert),
            ("ssl_key", &self.ssl_key),
        ] {
            if value.is_some() {
                m.insert(key.into(), opt(value));
            }
        }
        Value::Object(m)
    }

    /// Parses a connection URL such as the ones TablePlus exports:
    /// `mysql://user:pass@host:port/database?name=Label&env=production`.
    /// Parsed by hand because exported passwords often carry raw `#`, `@` or
    /// `/`, which a URL parser splits on.
    pub fn from_url(url: &str, name: Option<&str>) -> Result<Self, String> {
        let invalid = || "Invalid connection URL.".to_string();
        let url = php_trim(url);
        let (scheme, rest) = url.split_once("://").ok_or_else(invalid)?;
        if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(invalid());
        }
        // ponytail: plain URLs only; TablePlus "+ssh" URLs need their own parser.
        // The first "@" after which a valid host/port/path/query follows splits
        // the credentials, so "@" inside a query value stays in the query.
        // Ceiling: a password containing "@host?" still misparses.
        let (userinfo, hostpart) = rest
            .match_indices('@')
            .map(|(i, _)| Some(i))
            .chain(std::iter::once(None))
            .find_map(|at| {
                let (userinfo, tail) = match at {
                    Some(i) => (Some(&rest[..i]), &rest[i + 1..]),
                    None => (None, rest),
                };
                let userinfo_ok = userinfo.is_none_or(|u| {
                    let user = u.split_once(':').map_or(u, |(user, _)| user);
                    !user.contains(['@', '/'])
                });
                (userinfo_ok && parse_host_part(tail).is_some()).then_some((userinfo, tail))
            })
            .ok_or_else(invalid)?;
        let (host, port, path, query) = parse_host_part(hostpart).ok_or_else(invalid)?;
        let (user, pass) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((user, pass)) => (user, pass),
                None => (u, ""),
            },
            None => ("", ""),
        };

        let driver = match scheme.to_lowercase().as_str() {
            "mysql" | "mariadb" => "mysql",
            "pgsql" | "postgres" | "postgresql" => "pgsql",
            _ => {
                return Err(format!(
                    "Unsupported driver \"{scheme}\". Use mysql or pgsql (add sqlite profiles with connections:add)."
                ));
            }
        };

        let name = match name.filter(|n| !n.is_empty()) {
            Some(n) => n.to_string(),
            None => query_param(query, "name")
                .filter(|n| !n.is_empty())
                .ok_or("No profile name: pass one or add ?name= to the URL.")?,
        };
        // Profiles are stored under "connections.{name}" with dot notation.
        if name.contains('.') {
            return Err(format!(
                "Invalid profile name \"{name}\": dots are not allowed."
            ));
        }

        let default_port = if driver == "mysql" { 3306 } else { 5432 };
        // libpq-style TLS parameters (?sslmode=verify-ca&sslrootcert=...).
        let param = |k: &str| query_param(query, k).filter(|v| !v.is_empty());
        Ok(Self {
            ssl_mode: param("sslmode"),
            ssl_ca: param("sslrootcert"),
            ssl_cert: param("sslcert"),
            ssl_key: param("sslkey"),
            name,
            driver: driver.into(),
            host: Some(match host {
                "" => "127.0.0.1".into(),
                h => h.trim_matches(['[', ']']).to_string(),
            }),
            port: Some(if port.is_empty() {
                default_port
            } else {
                php_int(port)
            }),
            database: raw_url_decode(path),
            username: (!user.is_empty()).then(|| raw_url_decode(user)),
            password: (!pass.is_empty()).then(|| raw_url_decode(pass)),
            ..Self::default()
        })
    }

    pub fn with_database(&self, database: &str) -> Self {
        Self {
            database: database.into(),
            ..self.clone()
        }
    }
}

/// `host[:port][/path][?query]` after the credentials, or None when it is not
/// a valid one (host and path never contain "@").
fn parse_host_part(s: &str) -> Option<(&str, &str, &str, &str)> {
    let (host, rest) = if s.starts_with('[') {
        let end = s.find(']')?;
        let host = &s[..=end];
        if !host[1..end]
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
            || end == 1
        {
            return None;
        }
        (host, &s[end + 1..])
    } else {
        let end = s.find([':', '/', '?', '@', '[', ']']).unwrap_or(s.len());
        (&s[..end], &s[end..])
    };
    let (port, rest) = match rest.strip_prefix(':') {
        Some(r) => {
            let end = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
            if end == 0 {
                return None;
            }
            (&r[..end], &r[end..])
        }
        None => ("", rest),
    };
    let (path, rest) = match rest.strip_prefix('/') {
        Some(r) => {
            let end = r.find(['?', '@']).unwrap_or(r.len());
            (&r[..end], &r[end..])
        }
        None => ("", rest),
    };
    let query = match rest.strip_prefix('?') {
        Some(q) => q,
        None if rest.is_empty() => "",
        None => return None,
    };
    Some((host, port, path, query))
}

/// `parse_str()` lookup of one key (the last occurrence wins, like PHP).
fn query_param(query: &str, key: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (url_decode(k) == key).then(|| url_decode(v))
        })
        .next_back()
}

fn percent_decode(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(b) => {
                        out.push(b);
                        i += 3;
                        continue;
                    }
                    None => out.push(b'%'),
                }
            }
            b'+' if plus_as_space => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// PHP `rawurldecode()`.
fn raw_url_decode(s: &str) -> String {
    percent_decode(s, false)
}

/// PHP `urldecode()` (what `parse_str()` uses).
fn url_decode(s: &str) -> String {
    percent_decode(s, true)
}

/// PHP `(string)` cast of a decoded JSON value.
pub fn php_string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Bool(b) => if *b { "1" } else { "" }.into(),
        Value::String(s) => s.clone(),
        other => crate::stringify(other),
    }
}

/// PHP `(int)` on a decoded JSON value.
fn int_value(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n
            .as_i64()
            .unwrap_or_else(|| n.as_f64().unwrap_or(0.0) as i64),
        Value::String(s) => php_int(s),
        Value::Bool(b) => i64::from(*b),
        _ => 0,
    }
}

/// Home directory the way the PHP version resolved it: HOME, then USERPROFILE,
/// then HOMEDRIVE+HOMEPATH, then the working directory.
fn home() -> String {
    let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
    let home = var("HOME")
        .or_else(|| var("USERPROFILE"))
        .or_else(|| Some(format!("{}{}", var("HOMEDRIVE")?, var("HOMEPATH")?)))
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|d| d.display().to_string())
        })
        .unwrap_or_else(|| ".".into());
    home.trim_end_matches(['/', '\\']).to_string()
}

pub fn path() -> PathBuf {
    let sep = std::path::MAIN_SEPARATOR;
    PathBuf::from(format!("{}{sep}.db-cli{sep}config.json", home()))
}

fn load() -> Map<String, Value> {
    std::fs::read_to_string(path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .and_then(|v: Value| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default()
}

fn store(config: Map<String, Value>) -> Result<(), String> {
    let path = path();
    let dir = path.parent().expect("config path has a parent");
    if !dir.is_dir() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        let _ = builder.create(dir);
    }
    let eol = if cfg!(windows) { "\r\n" } else { "\n" };
    std::fs::write(&path, php_json_pretty(&Value::Object(config)) + eol)
        .map_err(|e| format!("Could not write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// `connections` as an object; a PHP-written empty `[]` (or a list) too.
fn connections(config: &Map<String, Value>) -> Map<String, Value> {
    match config.get("connections") {
        Some(Value::Object(m)) => m.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v.clone()))
            .collect(),
        _ => Map::new(),
    }
}

pub fn all() -> Vec<Connection> {
    connections(&load())
        .iter()
        .map(|(name, data)| Connection::from_value(name, data))
        .collect()
}

pub fn get(name: &str) -> Option<Connection> {
    all().into_iter().find(|c| c.name == name)
}

pub fn get_or_fail(name: &str) -> Result<Connection, String> {
    get(name).ok_or_else(|| {
        format!(
            "Connection \"{name}\" not found. Run `db connections:add` or `db connections:list`."
        )
    })
}

pub fn save(connection: &Connection) -> Result<(), String> {
    let mut config = load();
    let mut list = connections(&config);
    list.insert(connection.name.clone(), connection.to_value());
    config.insert("connections".into(), Value::Object(list));
    store(config)
}

pub fn forget(name: &str) -> Result<bool, String> {
    let mut config = load();
    let mut list = connections(&config);
    if list.shift_remove(name).is_none() {
        return Ok(false);
    }
    config.insert("connections".into(), Value::Object(list));
    store(config)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(u: &str, name: Option<&str>) -> Connection {
        Connection::from_url(u, name).unwrap()
    }

    #[test]
    fn parses_a_tableplus_url_with_special_characters_in_the_password() {
        let c = url(
            "mysql://user:pass_#_qu@l/q@db.example.com:3307/app?statusColor=005392&env=production&name=BANCO%20-%20Nuvem&tLSMode=0",
            None,
        );
        assert_eq!(c.name, "BANCO - Nuvem");
        assert_eq!(c.driver, "mysql");
        assert_eq!(c.username.as_deref(), Some("user"));
        assert_eq!(c.password.as_deref(), Some("pass_#_qu@l/q"));
        assert_eq!(c.host.as_deref(), Some("db.example.com"));
        assert_eq!(c.port, Some(3307));
        assert_eq!(c.database, "app");
    }

    #[test]
    fn reads_libpq_tls_parameters_and_stores_them_only_when_set() {
        let c = url(
            "postgres://u:p@db.example.com/app?sslmode=verify-full&sslrootcert=C%3A%2Fca.pem&sslcert=/c.pem&sslkey=/k.pem",
            Some("x"),
        );
        assert_eq!(c.ssl_mode.as_deref(), Some("verify-full"));
        assert_eq!(c.ssl_ca.as_deref(), Some("C:/ca.pem"));
        assert_eq!(c.ssl_cert.as_deref(), Some("/c.pem"));
        assert_eq!(c.ssl_key.as_deref(), Some("/k.pem"));
        assert_eq!(Connection::from_value("x", &c.to_value()), c);

        let plain = url("mysql://u:p@h/db", Some("x")).to_value();
        assert!(plain.get("ssl_mode").is_none());
    }

    #[test]
    fn fills_url_defaults_and_lets_the_name_argument_win() {
        let c = url("postgresql://app@10.0.0.5?name=ignored", Some("prod"));
        assert_eq!(c.name, "prod");
        assert_eq!(c.driver, "pgsql");
        assert_eq!(c.port, Some(5432));
        assert_eq!(c.password, None);
        assert_eq!(c.database, "");
    }

    #[test]
    fn keeps_an_at_inside_a_query_value_out_of_the_credentials() {
        let c = url(
            "mysql://user:p#ss@db.example.com:3306/app?name=ops@team&env=production",
            None,
        );
        assert_eq!(c.name, "ops@team");
        assert_eq!(c.password.as_deref(), Some("p#ss"));
        assert_eq!(c.host.as_deref(), Some("db.example.com"));
        assert_eq!(c.database, "app");
    }

    #[test]
    fn parses_bracketed_ipv6_hosts() {
        for (u, port) in [
            ("mysql://u:p@[::1]:3307/app", 3307),
            ("mysql://u:p@[::1]/app", 3306),
        ] {
            let c = url(u, Some("v6"));
            assert_eq!(c.host.as_deref(), Some("::1"));
            assert_eq!(c.port, Some(port));
            assert_eq!(c.database, "app");
        }
    }

    #[test]
    fn keeps_dollar_signs_and_the_name_zero() {
        assert_eq!(
            url("mysql://u:abc_$Thisxx28@h/db", Some("x"))
                .password
                .as_deref(),
            Some("abc_$Thisxx28")
        );
        assert_eq!(url("mysql://u:p@h/db?name=x", Some("0")).name, "0");
    }

    #[test]
    fn rejects_bad_urls() {
        for (u, name) in [
            ("mysql://u:p@h/db", None),
            ("mongodb://u:p@h/db?name=x", None),
            ("not a url", Some("x")),
            ("mysql://u:p@h/db?name=a.b", None),
            ("mysql://u:p@h/db", Some("a.b")),
        ] {
            assert!(Connection::from_url(u, name).is_err(), "{u}");
        }
    }

    #[test]
    fn derives_a_connection_on_another_database() {
        let server = Connection {
            host: Some("127.0.0.1".into()),
            username: Some("root".into()),
            ..Connection::new("server", "mysql")
        };
        let shop = server.with_database("shop");
        assert_eq!(shop.database, "shop");
        assert_eq!(shop.host, server.host);
        assert_eq!(shop.username, server.username);
    }

    #[test]
    fn reads_php_casts_from_stored_values() {
        let c = Connection::from_value(
            "x",
            &serde_json::json!({"port": "3307", "database": null, "host": 5}),
        );
        assert_eq!(c.driver, "mysql");
        assert_eq!(c.port, Some(3307));
        assert_eq!(c.database, "");
        assert_eq!(c.host.as_deref(), Some("5"));
    }
}
