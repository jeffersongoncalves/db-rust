use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("db-rust-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn db(home: &Path, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_db"))
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("COLUMNS", "80")
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn config_path(home: &Path) -> PathBuf {
    home.join(".db-cli").join("config.json")
}

fn config(home: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(config_path(home)).unwrap()).unwrap()
}

/// A sqlite profile "registry" with a tenants table.
fn registry(home: &Path) -> PathBuf {
    let file = home.join("registry.sqlite");
    rusqlite::Connection::open(&file)
        .unwrap()
        .execute_batch(
            "CREATE TABLE tenants (code TEXT, u TEXT, p TEXT, h TEXT, port INT, d TEXT);
             INSERT INTO tenants VALUES ('ACME', 'acme_user', 'p$ss!#@', '10.0.0.7', 3307, 'acme_db'),
                                        ('GLOBEX', 'globex_user', 'x', '10.0.0.8', 3306, 'globex_db');",
        )
        .unwrap();
    let (code, out, err) = db(
        home,
        &[
            "connections:add",
            "registry",
            "--driver=sqlite",
            &format!("--database={}", file.display()),
            "-n",
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    file
}

#[test]
fn adds_lists_and_removes_profiles_in_the_php_file_format() {
    let home = temp_home("profiles");
    let (code, out, _) = db(
        &home,
        &[
            "connections:add",
            "alfa",
            "--driver=pgsql",
            "--host=db.internal",
            "--port=5433",
            "--username=app",
            "--password=secret",
            "--ssh-host=bastion.example.com",
            "--ssh-username=deploy",
            "--docker-container=pg",
            "-n",
        ],
    );
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("INFO  Connection \"alfa\" saved to "), "{out}");

    let eol = if cfg!(windows) { "\r\n" } else { "\n" };
    let expected = r#"{
    "connections": {
        "alfa": {
            "driver": "pgsql",
            "host": "db.internal",
            "port": 5433,
            "database": "",
            "username": "app",
            "password": "secret",
            "ssh_host": "bastion.example.com",
            "ssh_port": 22,
            "ssh_username": "deploy",
            "ssh_private_key": null,
            "docker_container": "pg"
        }
    }
}"#;
    let written = std::fs::read_to_string(config_path(&home)).unwrap();
    assert_eq!(written, format!("{expected}{eol}"));

    let (_, out, _) = db(&home, &["conn:list"]);
    assert!(
        out.contains("| alfa | pgsql  | db.internal | -        | bastion.example.com |"),
        "{out}"
    );

    let (code, out, _) = db(&home, &["connections:remove", "alfa", "--force"]);
    assert_eq!(code, 0);
    assert!(out.contains("Connection \"alfa\" removed."), "{out}");
    let written = std::fs::read_to_string(config_path(&home)).unwrap();
    assert_eq!(written, format!("{{\n    \"connections\": []\n}}{eol}"));

    let (code, out, _) = db(&home, &["connections:remove", "alfa", "--force"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("ERROR  Connection \"alfa\" not found."),
        "{out}"
    );

    let (_, out, _) = db(&home, &["connections:list"]);
    assert!(out.contains("INFO  No results found."), "{out}");
}

#[test]
fn rejects_bad_profiles() {
    let home = temp_home("bad");
    let (code, out, _) = db(&home, &["connections:add", "a.b", "-n"]);
    assert_eq!(code, 1);
    assert!(out.contains("dots are not allowed."), "{out}");
    let (code, out, _) = db(&home, &["connections:add", "x", "--driver=oracle", "-n"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("Invalid driver \"oracle\". Use mysql, pgsql or sqlite."),
        "{out}"
    );
    let (code, out, _) = db(
        &home,
        &[
            "connections:add",
            "x",
            "--driver=mysql",
            "--docker-container=pg",
            "-n",
        ],
    );
    assert_eq!(code, 1);
    assert!(
        out.contains("--docker-container requires an SSH tunnel (--ssh-host)."),
        "{out}"
    );
}

#[test]
fn imports_a_profile_from_a_url() {
    let home = temp_home("import");
    let (code, out, err) = db(
        &home,
        &[
            "connections:import",
            "postgresql://app:p$ss@10.0.0.6:5432/app",
            "alfa",
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    let alfa = &config(&home)["connections"]["alfa"];
    assert_eq!(alfa["host"], "10.0.0.6");
    assert_eq!(alfa["driver"], "pgsql");
    assert_eq!(alfa["password"], "p$ss");

    // Existing profile without --force: the non-interactive answer is "no".
    let (code, out, _) = db(
        &home,
        &["connections:import", "mysql://u@h/db", "alfa", "-n"],
    );
    assert_eq!(code, 0);
    assert!(out.contains("WARN  Aborted."), "{out}");

    let (code, out, _) = db(&home, &["connections:import", "mongodb://u@h/db?name=x"]);
    assert_eq!(code, 1);
    assert!(out.contains("Unsupported driver \"mongodb\"."), "{out}");
}

#[test]
fn creates_one_profile_per_row_from_another_connection() {
    let home = temp_home("import-query");
    registry(&home);
    let sql = "SELECT lower(code) || '-prod' AS name, h AS host, port, d AS database, u AS username, p AS password FROM tenants";
    let (code, out, err) = db(&home, &["connections:import-query", "registry", sql]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(!out.contains("p$ss!#@"), "{out}");
    assert!(
        out.contains("\"acme-prod\" → mysql://10.0.0.7:3307/acme_db."),
        "{out}"
    );
    assert!(out.contains("2 profile(s) saved to "), "{out}");
    let acme = &config(&home)["connections"]["acme-prod"];
    assert_eq!(acme["port"], 3307);
    assert_eq!(acme["username"], "acme_user");
    assert_eq!(acme["password"], "p$ss!#@");

    // --name and --set
    let (code, out, err) = db(
        &home,
        &[
            "connections:import-query",
            "registry",
            "SELECT h AS host, d AS database FROM tenants WHERE code = 'ACME'",
            "--name=acme",
            "--set=driver=pgsql",
            "--set=port=5433",
            "--set=ssh_host=bastion",
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    let acme = &config(&home)["connections"]["acme"];
    assert_eq!(acme["driver"], "pgsql");
    assert_eq!(acme["port"], 5433);
    assert_eq!(acme["ssh_host"], "bastion");

    let many = "SELECT h AS host FROM tenants";
    assert_eq!(
        db(
            &home,
            &["connections:import-query", "registry", many, "--name=x"]
        )
        .0,
        1
    );
    assert_eq!(
        db(
            &home,
            &["connections:import-query", "registry", many, "--set=oops"]
        )
        .0,
        1
    );
    assert_eq!(
        db(&home, &["connections:import-query", "registry", many]).0,
        1
    );
    assert_eq!(
        db(
            &home,
            &[
                "connections:import-query",
                "registry",
                "DELETE FROM tenants"
            ]
        )
        .0,
        1
    );

    // Existing profiles are skipped unless forced.
    let one = "SELECT 'acme' AS name, '10.0.0.9' AS host";
    let (code, out, _) = db(&home, &["connections:import-query", "registry", one]);
    assert_eq!(code, 1);
    assert!(out.contains("\"acme\" already exists, skipped"), "{out}");
    let (code, _, _) = db(
        &home,
        &["connections:import-query", "registry", one, "--force"],
    );
    assert_eq!(code, 0);
    assert_eq!(config(&home)["connections"]["acme"]["host"], "10.0.0.9");
}

#[test]
fn explores_a_sqlite_database() {
    let home = temp_home("explore");
    registry(&home);

    let (code, out, err) = db(&home, &["tables", "registry", "--format=json"]);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(out, "[\n    {\n        \"table\": \"tenants\"\n    }\n]\n");

    let (code, out, _) = db(&home, &["describe", "registry", "tenants", "--format=csv"]);
    assert_eq!(code, 0);
    assert!(
        out.starts_with("cid,name,type,notnull,dflt_value,pk\n0,code,TEXT,0,NULL,0\n"),
        "{out}"
    );

    let (code, out, _) = db(
        &home,
        &[
            "sample",
            "registry",
            "tenants",
            "--column=port",
            "--distinct",
            "--format=csv",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(out, "port\n3307\n3306\n");

    let (code, out, _) = db(
        &home,
        &[
            "query",
            "registry",
            "select code, port from tenants",
            "--limit=1",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(
        out,
        "+------+------+\n| code | port |\n+------+------+\n| ACME | 3307 |\n+------+------+\n"
    );

    let (code, out, _) = db(&home, &["query", "registry", "delete from tenants"]);
    assert_eq!(code, 1);
    assert!(out.contains("ERROR  Only read-only statements are allowed (select/show/describe/explain/with/pragma). Got: DELETE."), "{out}");

    let (code, out, _) = db(&home, &["sample", "registry", "tenants", "--distinct"]);
    assert_eq!(code, 1);
    assert!(out.contains("--distinct requires --column."), "{out}");

    let (code, _, err) = db(&home, &["describe", "registry", "x;y"]);
    assert_eq!(code, 1);
    assert!(err.contains("Invalid identifier: x;y"), "{err}");
}

#[test]
fn benchmarks_statements_from_a_file() {
    let home = temp_home("bench");
    registry(&home);
    let file = home.join("queries.sql");
    std::fs::write(&file, "-- all\nselect * from tenants;\nselect 1;\n").unwrap();
    let (code, out, err) = db(
        &home,
        &[
            "benchmark",
            "registry",
            &format!("--file={}", file.display()),
            "--runs=3",
            "--format=json",
        ],
    );
    assert_eq!(code, 0, "{out}{err}");
    let rows: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rows[0]["query"], "all");
    assert_eq!(rows[0]["runs"], 3);
    assert_eq!(rows[0]["rows"], 2);
    assert_eq!(rows[1]["query"], "q2");
    assert!(rows[1]["median_ms"].is_number());

    let (code, out, _) = db(&home, &["benchmark", "registry"]);
    assert_eq!(code, 1);
    assert!(
        out.contains("Provide a SQL statement or --file=path.sql."),
        "{out}"
    );
    let (code, out, _) = db(
        &home,
        &["benchmark", "registry", "update tenants set u = 1"],
    );
    assert_eq!(code, 1);
    assert!(out.contains("[q1] Only read-only statements"), "{out}");
}

#[test]
fn fails_on_an_unknown_profile() {
    let home = temp_home("unknown");
    let (code, _, err) = db(&home, &["tables", "nope"]);
    assert_eq!(code, 1);
    assert!(
        err.contains(
            "Connection \"nope\" not found. Run `db connections:add` or `db connections:list`."
        ),
        "{err}"
    );
}
