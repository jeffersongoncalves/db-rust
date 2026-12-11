mod config;
mod db;
mod out;
mod ssh;

use clap::{CommandFactory, Parser, Subcommand};
use config::Connection;
use db::Row;
use out::Out;
use serde_json::Value;
use std::io::IsTerminal;
use std::process::ExitCode;

const REPO_OWNER: &str = "jeffersongoncalves";
const REPO_NAME: &str = "db-rust";

/// Inspect and query MySQL, PostgreSQL and SQLite through named connection profiles.
#[derive(Parser)]
#[command(name = "db", version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Do not ask any interactive question
    #[arg(short = 'n', long, global = true)]
    no_interaction: bool,
    /// Force ANSI output
    #[arg(long, global = true, hide = true)]
    ansi: bool,
    /// Disable ANSI output
    #[arg(long, global = true, hide = true)]
    no_ansi: bool,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)] // parsed once per run; boxing buys nothing
enum Command {
    /// Time read-only SQL statements over N runs (min/avg/median/max)
    Benchmark {
        /// Saved connection profile name
        connection: String,
        /// Read-only SQL statement (omit when using --file)
        sql: Option<String>,
        /// Path to a .sql file with one or more ;-terminated statements
        #[arg(long)]
        file: Option<String>,
        /// Executions measured per query
        #[arg(long, default_value = "10")]
        runs: String,
        /// Extra executions before measuring, discarded
        #[arg(long, default_value = "1")]
        warmup: String,
        /// Override the profile's database (same server, different database)
        #[arg(long)]
        database: Option<String>,
        /// table|json|csv
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Save a named database connection profile
    #[command(name = "connections:add")]
    ConnectionsAdd {
        /// Profile name (e.g. "alfa")
        name: Option<String>,
        /// mysql, pgsql or sqlite
        #[arg(long)]
        driver: Option<String>,
        /// Database host
        #[arg(long)]
        host: Option<String>,
        /// Database port
        #[arg(long)]
        port: Option<String>,
        /// Database name or, for sqlite, the file path. Leave empty for mysql/pgsql to connect to the server only (pick a database later with --database on each command)
        #[arg(long)]
        database: Option<String>,
        /// Database username
        #[arg(long)]
        username: Option<String>,
        /// Database password
        #[arg(long)]
        password: Option<String>,
        /// SSH bastion host to tunnel the database connection through (leave empty to connect directly)
        #[arg(long)]
        ssh_host: Option<String>,
        /// SSH port (default 22)
        #[arg(long)]
        ssh_port: Option<String>,
        /// SSH username
        #[arg(long)]
        ssh_username: Option<String>,
        /// Path to the SSH private key (leave empty to use ssh-agent/default identity)
        #[arg(long)]
        ssh_private_key: Option<String>,
        /// Docker container running the database on the SSH host; its IP is resolved on every connect and used instead of --host
        #[arg(long)]
        docker_container: Option<String>,
        /// TLS mode: disable, prefer, require, verify-ca or verify-full (default: verify-ca with --ssl-ca, require with only --ssl-cert, else pgsql prefer / mysql off)
        #[arg(long)]
        ssl_mode: Option<String>,
        /// CA certificate file (PEM or DER) the server certificate must chain to
        #[arg(long)]
        ssl_ca: Option<String>,
        /// Client certificate file (PEM), for servers that require one (needs --ssl-key)
        #[arg(long)]
        ssl_cert: Option<String>,
        /// Client private key file (PEM)
        #[arg(long)]
        ssl_key: Option<String>,
    },
    /// Save a connection profile from a connection URL (e.g. exported from TablePlus); prompts for the URL when omitted
    #[command(name = "connections:import")]
    ConnectionsImport {
        /// Connection URL, e.g. mysql://user:pass@host:3306/database?name=alfa. Omit it to paste the URL at a masked prompt (keeps the password out of shell history). If passed, use single quotes: inside double quotes the shell expands "$..." in the password
        url: Option<String>,
        /// Profile name (defaults to the URL's ?name= parameter)
        name: Option<String>,
        /// Overwrite an existing profile without asking
        #[arg(long)]
        force: bool,
    },
    /// Create connection profiles from the rows of a query run on another connection (credentials never hit the shell)
    #[command(name = "connections:import-query")]
    ConnectionsImportQuery {
        /// Saved connection profile to read the credentials from
        source: String,
        /// Read-only query returning one row per profile. Columns: name (required), driver, host, port, database, username, password, ssh_host, ssh_port, ssh_username, ssh_private_key, docker_container, ssl_mode, ssl_ca, ssl_cert, ssl_key
        sql: String,
        /// Profile name when the query returns a single row (instead of a "name" column)
        #[arg(long)]
        name: Option<String>,
        /// Default for a column the query does not return, e.g. --set=driver=pgsql --set=ssh_host=bastion
        #[arg(long)]
        set: Vec<String>,
        /// Override the source profile's database
        #[arg(long)]
        database: Option<String>,
        /// Row cap appended when the query has no LIMIT
        #[arg(long, default_value = "1000")]
        limit: String,
        /// Overwrite existing profiles (otherwise they are skipped)
        #[arg(long)]
        force: bool,
    },
    /// List saved database connection profiles
    #[command(name = "connections:list")]
    ConnectionsList,
    /// Remove a saved database connection profile
    #[command(name = "connections:remove")]
    ConnectionsRemove {
        /// Profile name
        name: String,
        /// Skip confirmation
        #[arg(long)]
        force: bool,
    },
    /// Show columns of a table (name, type, nullable, key, default)
    Describe {
        /// Saved connection profile name
        connection: String,
        /// Table name
        table: String,
        /// Override the profile's database (same server, different database)
        #[arg(long)]
        database: Option<String>,
        /// table|json|csv
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Run a read-only SQL statement (SELECT/SHOW/DESCRIBE/EXPLAIN/WITH/PRAGMA only)
    Query {
        /// Saved connection profile name
        connection: String,
        /// Read-only SQL statement
        sql: String,
        /// Override the profile's database (same server, different database)
        #[arg(long)]
        database: Option<String>,
        /// Row cap appended when the query has no LIMIT
        #[arg(long, default_value = "100")]
        limit: String,
        /// table|json|csv
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Preview rows (or distinct values of a column) from a table
    Sample {
        /// Saved connection profile name
        connection: String,
        /// Table name
        table: String,
        /// Override the profile's database (same server, different database)
        #[arg(long)]
        database: Option<String>,
        /// Limit to one column (default: all columns)
        #[arg(long)]
        column: Option<String>,
        /// Return distinct values (requires --column)
        #[arg(long)]
        distinct: bool,
        /// Row cap
        #[arg(long, default_value = "20")]
        limit: String,
        /// table|json|csv
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Update the db CLI to the latest version
    SelfUpdate {
        /// Only check for updates without installing
        #[arg(long)]
        check: bool,
    },
    /// List tables in a database
    Tables {
        /// Saved connection profile name
        connection: String,
        /// Override the profile's database (same server, different database)
        #[arg(long)]
        database: Option<String>,
        /// table|json|csv
        #[arg(long, default_value = "table")]
        format: String,
    },
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let cli = match Cli::try_parse_from(expand_command(args)) {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            // Like Symfony Console: usage errors exit 1, help/version exit 0.
            return ExitCode::from(u8::from(e.use_stderr()));
        }
    };
    let force_color = match (cli.ansi, cli.no_ansi) {
        (_, true) => Some(false),
        (true, _) => Some(true),
        _ => None,
    };
    let out = Out::new(force_color);
    let prompt = Prompt {
        interactive: !cli.no_interaction && std::io::stdin().is_terminal(),
    };
    let result = match cli.command {
        None => {
            let _ = Cli::command().print_help();
            Ok(true)
        }
        Some(command) => run(command, &out, &prompt),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            out.fail(&e);
            ExitCode::FAILURE
        }
    }
}

/// The profile, pointed at `--database` when given.
fn profile(name: &str, database: Option<&str>) -> Result<Connection, String> {
    let connection = config::get_or_fail(name)?;
    Ok(match database.filter(|d| php_truthy(d)) {
        Some(d) => connection.with_database(d),
        None => connection,
    })
}

fn run(command: Command, out: &Out, prompt: &Prompt) -> Result<bool, String> {
    match command {
        Command::Benchmark {
            connection,
            sql,
            file,
            runs,
            warmup,
            database,
            format,
        } => {
            let queries = match (&sql, &file) {
                (None, None) => {
                    out.error("Provide a SQL statement or --file=path.sql.");
                    return Ok(false);
                }
                (_, Some(file)) => {
                    if !std::path::Path::new(file).is_file() {
                        out.error(&format!("File not found: {file}"));
                        return Ok(false);
                    }
                    let content = std::fs::read(file).map_err(|e| e.to_string())?;
                    parse_sql_file(&String::from_utf8_lossy(&content))
                }
                (Some(sql), None) => vec![("q1".to_string(), sql.clone())],
            };
            let connection = profile(&connection, database.as_deref())?;
            let (mut db, _tunnel) = db::connect(&connection)?;
            let runs = php_int(&runs).max(1);
            let warmup = php_int(&warmup).max(0);

            let mut results = Vec::new();
            for (label, sql) in queries {
                let (mut times, rows) = match db::benchmark(&mut db, &sql, runs, warmup)? {
                    Ok(sample) => sample,
                    Err(db::Unsafe(message)) => {
                        out.error(&format!("[{label}] {message}"));
                        return Ok(false);
                    }
                };
                times.sort_by(f64::total_cmp);
                let count = times.len();
                let mut row = Row::new();
                row.insert("query".into(), label.into());
                row.insert("runs".into(), count.into());
                row.insert("min_ms".into(), round2(times[0]));
                row.insert(
                    "avg_ms".into(),
                    round2(times.iter().sum::<f64>() / count as f64),
                );
                row.insert("median_ms".into(), round2(times[count / 2]));
                row.insert("max_ms".into(), round2(times[count - 1]));
                row.insert("rows".into(), rows.into());
                results.push(row);
            }
            render_rows(out, &results, &format);
            Ok(true)
        }
        Command::ConnectionsAdd {
            name,
            driver,
            host,
            port,
            database,
            username,
            password,
            ssh_host,
            ssh_port,
            ssh_username,
            ssh_private_key,
            docker_container,
            ssl_mode,
            ssl_ca,
            ssl_cert,
            ssl_key,
        } => {
            let opt = |v: Option<String>| v.filter(|s| php_truthy(s));
            let name = opt(name).map_or_else(|| prompt.text("Profile name", "", "", true), Ok)?;
            // Profiles are stored under "connections.{name}" with dot notation.
            if name.contains('.') {
                out.error(&format!(
                    "Invalid profile name \"{name}\": dots are not allowed."
                ));
                return Ok(false);
            }
            let driver = opt(driver).map_or_else(
                || {
                    prompt.select(
                        "Driver",
                        &[
                            ("mysql", "MySQL"),
                            ("pgsql", "PostgreSQL"),
                            ("sqlite", "SQLite"),
                        ],
                        0,
                    )
                },
                Ok,
            )?;
            if !matches!(driver.as_str(), "mysql" | "pgsql" | "sqlite") {
                out.error(&format!(
                    "Invalid driver \"{driver}\". Use mysql, pgsql or sqlite."
                ));
                return Ok(false);
            }
            let docker_option = docker_container.clone().filter(|s| php_truthy(s));
            let mut connection = Connection::new(&name, &driver);
            let mut container = None;

            if driver == "sqlite" {
                connection.database = opt(database)
                    .map_or_else(|| prompt.text("Database file path", "", "", true), Ok)?;
            } else {
                let host =
                    opt(host).map_or_else(|| prompt.text("Host", "127.0.0.1", "", true), Ok)?;
                let default_port = if driver == "mysql" { "3306" } else { "5432" };
                let port =
                    opt(port).map_or_else(|| prompt.text("Port", default_port, "", true), Ok)?;
                let database = opt(database).map_or_else(
                    || {
                        let hint =
                            "Leave empty to connect to the server only, without picking a database";
                        prompt.text("Database name", "", hint, false)
                    },
                    Ok,
                )?;
                let username =
                    opt(username).map_or_else(|| prompt.text("Username", "root", "", false), Ok)?;
                let password = opt(password).map_or_else(|| prompt.password("Password", ""), Ok)?;
                let ssh_host = match opt(ssh_host) {
                    Some(h) => h,
                    None if prompt.confirm("Connect through an SSH tunnel?", false)? => {
                        prompt.text("SSH host", "", "", true)?
                    }
                    None => String::new(),
                };
                connection.host = Some(host);
                connection.port = Some(php_int(&port));
                connection.database = database;
                connection.username = Some(username).filter(|s| php_truthy(s));
                connection.password = Some(password).filter(|s| php_truthy(s));
                // ponytail: flags only, no prompts; most servers need no TLS files.
                connection.ssl_mode = opt(ssl_mode);
                connection.ssl_ca = opt(ssl_ca);
                connection.ssl_cert = opt(ssl_cert);
                connection.ssl_key = opt(ssl_key);

                if php_truthy(&ssh_host) {
                    let ssh_port = opt(ssh_port)
                        .map_or_else(|| prompt.text("SSH port", "22", "", true), Ok)?;
                    let ssh_username = opt(ssh_username)
                        .map_or_else(|| prompt.text("SSH username", "", "", true), Ok)?;
                    let key = opt(ssh_private_key).map_or_else(
                        || {
                            let hint = "Leave empty to use ssh-agent/default identity";
                            prompt.text("SSH private key path", "", hint, false)
                        },
                        Ok,
                    )?;
                    container = Some(docker_option.clone().map_or_else(
                        || {
                            let hint = "Leave empty unless the database runs in a Docker container with no published port";
                            prompt.text("Docker container name", "", hint, false)
                        },
                        Ok,
                    )?);
                    connection.ssh_port = Some(php_int(&ssh_port));
                    connection.ssh_username = Some(ssh_username);
                    connection.ssh_private_key = Some(key).filter(|s| php_truthy(s));
                    connection.ssh_host = Some(ssh_host);
                }
            }
            if container.is_none() && docker_option.is_some() {
                out.error("--docker-container requires an SSH tunnel (--ssh-host).");
                return Ok(false);
            }
            connection.docker_container = container.filter(|s| php_truthy(s));
            config::save(&connection)?;
            out.info(&format!(
                "Connection \"{name}\" saved to {}",
                config::path().display()
            ));
            Ok(true)
        }
        Command::ConnectionsImport { url, name, force } => {
            let parsed = (|| {
                // Without the argument, the URL is read from a masked prompt: it stays
                // out of shell history and the process list, and never goes through
                // the shell, so "$", "!" etc. in the password survive.
                let url = match url {
                    Some(url) => url,
                    None => prompt.secret("Connection URL", true)?,
                };
                Connection::from_url(&url, name.as_deref().filter(|n| !n.is_empty()))
            })();
            let connection = match parsed {
                Ok(c) => c,
                Err(e) => {
                    out.error(&e);
                    return Ok(false);
                }
            };
            if config::get(&connection.name).is_some()
                && !force
                && !prompt.confirm(
                    &format!(
                        "Connection \"{}\" already exists. Overwrite?",
                        connection.name
                    ),
                    false,
                )?
            {
                out.warn("Aborted.");
                return Ok(true);
            }
            config::save(&connection)?;
            out.info(&format!(
                "Connection \"{}\" saved to {}",
                connection.name,
                config::path().display()
            ));
            Ok(true)
        }
        Command::ConnectionsImportQuery {
            source,
            sql,
            name,
            set,
            database,
            limit,
            force,
        } => {
            let source = profile(&source, database.as_deref())?;
            let rows = {
                let (mut db, _tunnel) = db::connect(&source)?;
                match db::query(&mut db, &sql, php_int(&limit))? {
                    Ok(rows) => rows,
                    Err(db::Unsafe(message)) => {
                        out.error(&message);
                        return Ok(false);
                    }
                }
            };
            if rows.is_empty() {
                out.warn("The query returned no rows.");
                return Ok(false);
            }
            let name_option = name.unwrap_or_default();
            if !name_option.is_empty() && rows.len() > 1 {
                out.error(
                    "--name needs a query that returns a single row; return a \"name\" column instead.",
                );
                return Ok(false);
            }
            let mut defaults = Row::new();
            for pair in &set {
                match pair.split_once('=') {
                    Some((key, value)) if !php_trim(key).is_empty() => {
                        defaults.insert(php_trim(key).to_lowercase(), value.into());
                    }
                    _ => {
                        out.error(&format!("Invalid --set \"{pair}\". Use key=value."));
                        return Ok(false);
                    }
                }
            }

            let mut saved = 0;
            for (index, row) in rows.into_iter().enumerate() {
                let mut data = Row::new();
                for (key, value) in row {
                    let key = key.to_lowercase();
                    if !value.is_null() && value != Value::String(String::new()) {
                        data.insert(key, value);
                    } else {
                        // array_change_key_case + filter: a later empty duplicate drops the key.
                        data.shift_remove(&key);
                    }
                }
                for (key, value) in &defaults {
                    data.entry(key.clone()).or_insert_with(|| value.clone());
                }
                let name = if name_option.is_empty() {
                    data.get("name").map(config::php_string).unwrap_or_default()
                } else {
                    name_option.clone()
                };
                let name = php_trim(&name).to_string();
                if name.is_empty() || name.contains('.') {
                    out.warn(&format!(
                        "Row {index}: missing or invalid \"name\" column (dots are not allowed), skipped."
                    ));
                    continue;
                }
                // ponytail: target driver defaults to the source's; sqlite sources default to mysql.
                let driver = if source.driver == "sqlite" {
                    "mysql"
                } else {
                    &source.driver
                };
                data.entry("driver").or_insert_with(|| driver.into());
                let connection = Connection::from_value(&name, &Value::Object(data));

                if config::get(&name).is_some() && !force {
                    out.warn(&format!(
                        "\"{name}\" already exists, skipped (use --force to overwrite)."
                    ));
                    continue;
                }
                config::save(&connection)?;
                saved += 1;
                // Never echo username/password: they came from the database, not from the user.
                out.info(&format!(
                    "\"{name}\" → {}://{}:{}/{}",
                    connection.driver,
                    connection.host.as_deref().unwrap_or_default(),
                    connection.port.map_or(String::new(), |p| p.to_string()),
                    connection.database
                ));
            }
            println!("{saved} profile(s) saved to {}", config::path().display());
            Ok(saved > 0)
        }
        Command::ConnectionsList => {
            let rows: Vec<Vec<String>> = config::all()
                .into_iter()
                .map(|c| {
                    vec![
                        c.name,
                        c.driver,
                        c.host.unwrap_or_else(|| "-".into()),
                        if c.database.is_empty() {
                            "-".into()
                        } else {
                            c.database
                        },
                        c.ssh_host.unwrap_or_else(|| "-".into()),
                    ]
                })
                .collect();
            render_table(out, &["name", "driver", "host", "database", "ssh"], &rows);
            Ok(true)
        }
        Command::ConnectionsRemove { name, force } => {
            if !force && !prompt.confirm(&format!("Remove connection \"{name}\"?"), false)? {
                out.warn("Aborted.");
                return Ok(true);
            }
            if !config::forget(&name)? {
                out.error(&format!("Connection \"{name}\" not found."));
                return Ok(false);
            }
            out.info(&format!("Connection \"{name}\" removed."));
            Ok(true)
        }
        Command::Describe {
            connection,
            table,
            database,
            format,
        } => {
            let connection = profile(&connection, database.as_deref())?;
            let (mut db, _tunnel) = db::connect(&connection)?;
            let rows = db::describe(&mut db, &table)?;
            render_rows(out, &rows, &format);
            Ok(true)
        }
        Command::Query {
            connection,
            sql,
            database,
            limit,
            format,
        } => {
            let connection = profile(&connection, database.as_deref())?;
            let (mut db, _tunnel) = db::connect(&connection)?;
            match db::query(&mut db, &sql, php_int(&limit))? {
                Ok(rows) => {
                    render_rows(out, &rows, &format);
                    Ok(true)
                }
                Err(db::Unsafe(message)) => {
                    out.error(&message);
                    Ok(false)
                }
            }
        }
        Command::Sample {
            connection,
            table,
            database,
            column,
            distinct,
            limit,
            format,
        } => {
            let connection = profile(&connection, database.as_deref())?;
            let (mut db, _tunnel) = db::connect(&connection)?;
            if distinct && column.is_none() {
                out.error("--distinct requires --column.");
                return Ok(false);
            }
            let rows = db::sample(
                &mut db,
                &table,
                column.as_deref(),
                distinct,
                php_int(&limit),
            )?;
            render_rows(out, &rows, &format);
            Ok(true)
        }
        Command::SelfUpdate { check } => Ok(self_update(out, check)),
        Command::Tables {
            connection,
            database,
            format,
        } => {
            let connection = profile(&connection, database.as_deref())?;
            let (mut db, _tunnel) = db::connect(&connection)?;
            let rows: Vec<Row> = db::tables(&mut db)?
                .into_iter()
                .map(|table| {
                    let mut row = Row::new();
                    row.insert("table".into(), table.into());
                    row
                })
                .collect();
            render_rows(out, &rows, &format);
            Ok(true)
        }
    }
}

/// Splits a .sql file into labeled statements. A `-- label` comment line
/// inside a statement becomes its label; otherwise it's q1, q2, ...
fn parse_sql_file(content: &str) -> Vec<(String, String)> {
    let chunks: Vec<&str> = content
        .split(';')
        .map(php_trim)
        .filter(|c| php_truthy(c))
        .collect();
    let mut queries: Vec<(String, String)> = Vec::new();
    for (i, chunk) in chunks.into_iter().enumerate() {
        let mut label = format!("q{}", i + 1);
        let mut sql = chunk.to_string();
        // preg_match('/^--\s*(.+)$/m'): the first line starting with "--".
        let comment = chunk.split('\n').enumerate().find_map(|(n, line)| {
            let after = line.strip_prefix("--")?;
            // \s* may run over line breaks onto the next lines.
            let rest: String = std::iter::once(after)
                .chain(chunk.split('\n').skip(n + 1))
                .collect::<Vec<_>>()
                .join("\n");
            let rest = rest.trim_start_matches(|c: char| {
                matches!(c, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
            });
            let text = rest.split('\n').next().unwrap_or("");
            (!text.is_empty()).then(|| text.to_string())
        });
        if let Some(text) = comment {
            label = php_trim(&text).to_string();
            let kept: Vec<&str> = chunk
                .split('\n')
                .map(|line| if line.starts_with("--") { "" } else { line })
                .collect();
            sql = php_trim(&kept.join("\n")).to_string();
        }
        match queries.iter_mut().find(|(l, _)| *l == label) {
            Some(existing) => existing.1 = sql,
            None => queries.push((label, sql)),
        }
    }
    queries
}

/// PHP `round($v, 2)` as a JSON number.
fn round2(v: f64) -> Value {
    let rounded = (v * 100.0).round() / 100.0;
    serde_json::Number::from_f64(rounded).map_or(Value::Null, Value::Number)
}

/// Symfony-style command abbreviations: `db conn:l`, `db q`, ...
fn expand_command(mut args: Vec<String>) -> Vec<String> {
    let Some(given) = args.get(1).filter(|a| !a.starts_with('-')).cloned() else {
        return args;
    };
    let names: Vec<String> = Cli::command()
        .get_subcommands()
        .map(|c| c.get_name().to_string())
        .collect();
    if names.contains(&given) {
        return args;
    }
    let parts: Vec<String> = given.to_lowercase().split(':').map(String::from).collect();
    let matches: Vec<&String> = names
        .iter()
        .filter(|name| {
            let segments: Vec<&str> = name.split(':').collect();
            segments.len() == parts.len()
                && segments
                    .iter()
                    .zip(&parts)
                    .all(|(s, p)| s.starts_with(p.as_str()))
        })
        .collect();
    if let [only] = matches[..] {
        args[1] = only.clone();
    }
    args
}

/// Laravel-Prompts-like questions; without a terminal (or with `-n`) the
/// default is taken, and a required empty answer fails.
struct Prompt {
    interactive: bool,
}

impl Prompt {
    fn label(label: &str, hint: &str) -> String {
        match hint {
            "" => label.to_string(),
            hint => format!("{label} ({hint})"),
        }
    }

    fn text(
        &self,
        label: &str,
        default: &str,
        hint: &str,
        required: bool,
    ) -> Result<String, String> {
        if !self.interactive {
            return match default {
                "" if required => Err("Required.".into()),
                d => Ok(d.to_string()),
            };
        }
        let mut input = dialoguer::Input::<String>::new()
            .with_prompt(Self::label(label, hint))
            .allow_empty(!required);
        if !default.is_empty() {
            input = input.default(default.to_string());
        }
        input.interact_text().map_err(|e| e.to_string())
    }

    fn password(&self, label: &str, hint: &str) -> Result<String, String> {
        if !self.interactive {
            return Ok(String::new());
        }
        dialoguer::Password::new()
            .with_prompt(Self::label(label, hint))
            .allow_empty_password(true)
            .interact()
            .map_err(|e| e.to_string())
    }

    /// Masked input that must not be empty.
    fn secret(&self, label: &str, required: bool) -> Result<String, String> {
        if !self.interactive {
            return Err("Required.".into());
        }
        dialoguer::Password::new()
            .with_prompt(label)
            .allow_empty_password(!required)
            .interact()
            .map_err(|e| e.to_string())
    }

    fn select(
        &self,
        label: &str,
        options: &[(&str, &str)],
        default: usize,
    ) -> Result<String, String> {
        if !self.interactive {
            return Ok(options[default].0.to_string());
        }
        let labels: Vec<&str> = options.iter().map(|(_, l)| *l).collect();
        dialoguer::Select::new()
            .with_prompt(label)
            .items(&labels)
            .default(default)
            .interact()
            .map(|i| options[i].0.to_string())
            .map_err(|e| e.to_string())
    }

    fn confirm(&self, label: &str, default: bool) -> Result<bool, String> {
        if !self.interactive {
            return Ok(default);
        }
        dialoguer::Confirm::new()
            .with_prompt(label)
            .default(default)
            .interact()
            .map_err(|e| e.to_string())
    }
}

/// PHP's `(int)` cast: leading integer, or 0.
pub fn php_int(s: &str) -> i64 {
    let s = s.trim_start();
    let end = s
        .char_indices()
        .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+'))))
        .map_or(s.len(), |(i, _)| i);
    s[..end].parse().unwrap_or(0)
}

/// PHP truthiness of a string option (`?:`): "" and "0" are falsy.
fn php_truthy(s: &str) -> bool {
    !matches!(s, "" | "0")
}

/// PHP `trim()` with its default characters.
fn php_trim(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\n', '\r', '\0', '\x0B'])
}

/// What PHP's json_decode/json_encode round trip does to a map: an empty one
/// or one keyed 0..n becomes a list.
fn php_normalize(value: &Value) -> Value {
    match value {
        Value::Object(m) => {
            let is_list = m.keys().enumerate().all(|(i, k)| *k == i.to_string());
            if is_list {
                Value::Array(m.values().map(php_normalize).collect())
            } else {
                Value::Object(
                    m.iter()
                        .map(|(k, v)| (k.clone(), php_normalize(v)))
                        .collect(),
                )
            }
        }
        Value::Array(a) => Value::Array(a.iter().map(php_normalize).collect()),
        other => other.clone(),
    }
}

/// `json_encode($v, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)`.
pub fn php_json_pretty(value: &Value) -> String {
    use serde::Serialize;
    let mut buf = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
    php_normalize(value)
        .serialize(&mut ser)
        .expect("JSON values always serialize");
    String::from_utf8(buf).expect("serde_json writes UTF-8")
}

/// PHP `(string)` of a float: no trailing `.0`.
fn php_float(f: f64) -> String {
    if f.fract() == 0.0 && f.abs() < 1e15 {
        format!("{}", f as i64)
    } else {
        f.to_string()
    }
}

/// A cell for table/csv output, like the PHP version's stringifyRows().
pub fn stringify(value: &Value) -> String {
    match value {
        Value::Null => "NULL".into(),
        Value::Bool(b) => if *b { "1" } else { "0" }.into(),
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() => php_float(f),
            _ => n.to_string(),
        },
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn render_table(out: &Out, headers: &[&str], rows: &[Vec<String>]) {
    if rows.is_empty() {
        out.info("No results found.");
    } else {
        out.table(headers, rows);
    }
}

/// Rows as table (human), json, or csv (for LLM/pipe consumption).
fn render_rows(out: &Out, rows: &[Row], format: &str) {
    let headers: Vec<&str> = rows
        .first()
        .map_or(vec![], |r| r.keys().map(String::as_str).collect());
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.values().map(stringify).collect())
        .collect();
    match format {
        "json" => {
            let rows = Value::Array(rows.iter().cloned().map(Value::Object).collect());
            println!("{}", php_json_pretty(&rows));
        }
        "csv" => {
            if !rows.is_empty() {
                print!("{}", csv_line(&headers));
                for row in &cells {
                    print!("{}", csv_line(row));
                }
            }
        }
        _ => render_table(out, &headers, &cells),
    }
}

/// PHP `fputcsv` with its defaults (`,` `"` `\` and "\n").
fn csv_line(fields: &[impl AsRef<str>]) -> String {
    let fields: Vec<String> = fields
        .iter()
        .map(|f| {
            let f = f.as_ref();
            if !f.contains([',', '"', '\\', '\n', '\r', '\t', ' ']) {
                return f.to_string();
            }
            let mut quoted = String::from('"');
            let mut escaped = false;
            for c in f.chars() {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    quoted.push('"');
                }
                quoted.push(c);
            }
            quoted.push('"');
            quoted
        })
        .collect();
    fields.join(",") + "\n"
}

fn self_update(out: &Out, check: bool) -> bool {
    let current = env!("CARGO_PKG_VERSION");
    out.info(&format!("Current version: <comment>{current}</comment>"));

    let releases = match self_update::backends::github::Update::configure()
        .repo_owner(REPO_OWNER)
        .repo_name(REPO_NAME)
        .bin_name("db")
        .current_version(current)
        .build()
        .and_then(|u| u.get_latest_release())
    {
        Ok(r) => r,
        Err(e) => {
            out.error(&format!("Failed to fetch latest release from GitHub: {e}"));
            return false;
        }
    };
    let Some(release) = releases.latest() else {
        out.error("Invalid release data from GitHub.");
        return false;
    };
    let latest = release.version().trim_start_matches('v').to_string();

    if !self_update::version::bump_is_greater(current, &latest).unwrap_or(false) {
        out.info("You are already using the latest version.");
        return true;
    }
    out.info(&format!(
        "A new version is available: <comment>{latest}</comment>"
    ));
    if check {
        return true;
    }

    let target = self_update::get_target();
    let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
    let asset_name = format!("{REPO_NAME}-{latest}-{target}.{ext}");
    let Some(asset) = release.assets().iter().find(|a| a.name() == asset_name) else {
        out.error(&format!(
            "Release asset {asset_name} not found in the latest release."
        ));
        return false;
    };

    let result = (|| -> Result<(), String> {
        let tmp = std::env::temp_dir().join(format!("db_{}", std::process::id()));
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        let archive = tmp.join(&asset_name);
        out.task("Downloading update", || {
            let mut file = std::fs::File::create(&archive).map_err(|e| e.to_string())?;
            self_update::Download::from_url(asset.download_url())
                .request_header("Accept", "application/octet-stream")
                .download_to(&mut file)
                .map_err(|e| format!("Failed to download the update: {e}"))
        })?;
        let bin = format!("db{}", std::env::consts::EXE_SUFFIX);
        let replaced = out.task("Replacing binary", || {
            self_update::Extract::from_source(&archive)
                .extract_file(&tmp, &bin)
                .map_err(|e| format!("Failed to extract the update: {e}"))?;
            self_replace::self_replace(tmp.join(&bin))
                .map_err(|e| format!("Failed to replace the binary: {e}"))
        });
        let _ = std::fs::remove_dir_all(&tmp);
        replaced
    })();

    if let Err(e) = result {
        out.error(&e);
        return false;
    }
    println!();
    out.info(&format!(
        "Successfully updated to <comment>{latest}</comment>."
    ));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn casts_like_php() {
        assert_eq!(php_int("20"), 20);
        assert_eq!(php_int("50abc"), 50);
        assert_eq!(php_int("abc"), 0);
        assert!(!php_truthy("0") && !php_truthy("") && php_truthy("a"));
        assert_eq!(stringify(&json!(3.0)), "3");
        assert_eq!(stringify(&json!(0.25)), "0.25");
        assert_eq!(stringify(&json!(null)), "NULL");
    }

    #[test]
    fn writes_csv_like_fputcsv() {
        assert_eq!(
            csv_line(&["a", "b c", "x,y", r#"q"q"#, r#"e\"e"#]),
            "a,\"b c\",\"x,y\",\"q\"\"q\",\"e\\\"e\"\n"
        );
    }

    #[test]
    fn splits_a_sql_file_into_labeled_statements() {
        let queries = parse_sql_file(
            "-- open orders\nselect * from orders where status = 'open';\n\nselect 1;\n-- open orders\nselect 2;",
        );
        assert_eq!(
            queries,
            [
                ("open orders".to_string(), "select 2".to_string()),
                ("q2".to_string(), "select 1".to_string()),
            ]
        );
    }

    #[test]
    fn expands_symfony_style_abbreviations() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            expand_command(args(&["db", "conn:l"]))[1],
            "connections:list"
        );
        assert_eq!(expand_command(args(&["db", "q", "c"]))[1], "query");
        assert_eq!(
            expand_command(args(&["db", "connections:imp"]))[1],
            "connections:imp"
        );
    }
}
