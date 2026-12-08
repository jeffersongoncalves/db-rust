//! Local port forward through the system `ssh` client, so `~/.ssh/config`, the
//! agent and keys apply as usual.

use crate::config::Connection;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT_SECONDS: u64 = 10;

/// The running `ssh -N -L` process; killed when dropped.
pub struct Tunnel {
    child: Child,
    pub port: u16,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn failed(name: &str, reason: &str) -> String {
    let reason = match reason.trim() {
        "" => "ssh exited unexpectedly",
        r => r,
    };
    format!("SSH tunnel for \"{name}\" failed: {reason}")
}

pub fn container_unresolved(container: &str, ssh_host: &str, error_output: &str) -> String {
    let error = error_output.trim();
    let lower = error.to_lowercase();
    let reason = if lower.contains("permission denied") {
        "permission denied (is the SSH user in the docker group?)"
    } else if lower.contains("no such object") || lower.contains("no such container") {
        "not found"
    } else if error.is_empty() {
        "has no IP address (is it attached to a Docker network?)"
    } else {
        error
    };
    format!("Docker container \"{container}\" on {ssh_host}: {reason}")
}

/// Open a local port forward to the connection's real host:port (or its Docker
/// container's current IP) and wait until it accepts connections.
pub fn open(connection: &Connection) -> Result<Tunnel, String> {
    // Resolved on every connect: a container's IP changes whenever it is recreated.
    let target = match &connection.docker_container {
        Some(_) => Some(container_ip(connection)?),
        None => None,
    };

    // ponytail: bind-then-close to find a free port; a rival process could grab
    // it before ssh binds. Upgrade to a retry loop if this ever proves flaky.
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .map_err(|e| format!("Could not allocate a local port for the SSH tunnel: {e}"))?
        .port();

    let args = command(connection, port, target.as_deref());
    let child = Command::new(&args[0])
        .args(&args[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed(&connection.name, &e.to_string()))?;
    let mut tunnel = Tunnel { child, port };

    let deadline = Instant::now() + Duration::from_secs(CONNECT_TIMEOUT_SECONDS);
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    while Instant::now() < deadline {
        if let Ok(Some(_)) = tunnel.child.try_wait() {
            let mut err = String::new();
            if let Some(mut stderr) = tunnel.child.stderr.take() {
                let _ = stderr.read_to_string(&mut err);
            }
            return Err(failed(&connection.name, &err));
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(tunnel);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "SSH tunnel for \"{}\" timed out waiting for the forwarded port to open.",
        connection.name
    ))
}

/// `ssh -N -L local:host:port ...` argv forwarding to the connection's real
/// host:port (or `target_host`:port) through its SSH bastion.
pub fn command(connection: &Connection, local_port: u16, target_host: Option<&str>) -> Vec<String> {
    let host = target_host.or(connection.host.as_deref()).unwrap_or("");
    let port = connection.port.map_or(String::new(), |p| p.to_string());
    let mut args = vec![
        "ssh".to_string(),
        "-N".into(),
        "-L".into(),
        format!("{local_port}:{host}:{port}"),
        "-p".into(),
        connection.ssh_port.unwrap_or(22).to_string(),
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
    ];
    args.extend(destination(connection));
    args
}

/// `ssh ... <script>` argv printing the container's networks on the SSH host
/// as space separated `network=ip` pairs. The container is matched by exact
/// name, else by name prefix (a swarm task is `<stack>_<service>.<slot>.<id>`),
/// and its docker_gwbridge IP is added, since swarm overlay IPs are not
/// reachable from the host.
pub fn docker_inspect_command(connection: &Connection) -> Vec<String> {
    let name = connection.docker_container.as_deref().unwrap_or_default();
    let script = [
        format!(
            "c=$(docker container inspect -f '{{{{.Id}}}}' {} 2>/dev/null || docker ps -q --no-trunc -f {} | head -n 1)",
            shell_quote(name),
            shell_quote(&format!("name=^/?{}", preg_quote(name)))
        ),
        format!(
            "[ -n \"$c\" ] || {{ echo {} >&2; exit 1; }}",
            shell_quote(&format!("No such container: {name}"))
        ),
        "docker container inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' \"$c\"".to_string(),
        "docker network inspect -f \"{{with index .Containers \\\"$c\\\"}}docker_gwbridge={{.IPv4Address}}{{end}}\" docker_gwbridge 2>/dev/null || true".to_string(),
    ]
    .join("; ");

    let mut args = vec![
        "ssh".to_string(),
        "-p".into(),
        connection.ssh_port.unwrap_or(22).to_string(),
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
    ];
    args.extend(destination(connection));
    args.push(script);
    args
}

/// The host-reachable IP from `docker_inspect_command()` output:
/// docker_gwbridge when present (swarm), else the first network's IP.
pub fn pick_container_ip(output: &str) -> Option<String> {
    let mut ips: Vec<(&str, &str)> = Vec::new();
    for pair in output.split_whitespace() {
        let (network, ip) = pair.split_once('=').unwrap_or((pair, ""));
        // network inspect prints CIDR (172.18.0.5/16)
        if let Some(ip) = ip.split('/').find(|s| !s.is_empty())
            && !ips.iter().any(|(n, _)| *n == network)
        {
            ips.push((network, ip));
        }
    }
    ips.iter()
        .find(|(n, _)| *n == "docker_gwbridge")
        .or(ips.first())
        .map(|(_, ip)| ip.to_string())
}

// ponytail: no gwbridge → first network's IP wins; add a docker_network option if that picks the wrong one.
fn container_ip(connection: &Connection) -> Result<String, String> {
    let container = connection.docker_container.as_deref().unwrap_or_default();
    let ssh_host = connection.ssh_host.as_deref().unwrap_or_default();
    let fail = |reason: &str| container_unresolved(container, ssh_host, reason);
    let args = docker_inspect_command(connection);
    let mut child = Command::new(&args[0])
        .args(&args[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| fail(&e.to_string()))?;

    let timeout = CONNECT_TIMEOUT_SECONDS * 2;
    let deadline = Instant::now() + Duration::from_secs(timeout);
    while child
        .try_wait()
        .map_err(|e| fail(&e.to_string()))?
        .is_none()
    {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(fail(&format!(
                "timed out after {timeout}s waiting for ssh/docker inspect"
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output().map_err(|e| fail(&e.to_string()))?;
    let ip = pick_container_ip(&String::from_utf8_lossy(&output.stdout));
    match ip {
        Some(ip) if output.status.success() => Ok(ip),
        _ => Err(fail(&String::from_utf8_lossy(&output.stderr))),
    }
}

/// `-i key user@host` for every ssh invocation.
fn destination(connection: &Connection) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(key) = &connection.ssh_private_key {
        args.extend(["-i".into(), key.clone()]);
    }
    let host = connection.ssh_host.as_deref().unwrap_or_default();
    args.push(match &connection.ssh_username {
        Some(user) => format!("{user}@{host}"),
        None => host.to_string(),
    });
    args
}

/// POSIX single-quoting for the remote shell.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// PHP `preg_quote()` without a delimiter.
fn preg_quote(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        if c == '\0' {
            out.push_str("\\000");
            continue;
        }
        if ".\\+*?[^]$(){}=!<>|:-#".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(f: impl FnOnce(&mut Connection)) -> Connection {
        let mut c = Connection::new("alfa", "mysql");
        f(&mut c);
        c
    }

    #[test]
    fn builds_an_ssh_l_command_with_a_private_key_and_username() {
        let c = conn(|c| {
            c.host = Some("db.internal".into());
            c.port = Some(3306);
            c.ssh_host = Some("bastion.example.com".into());
            c.ssh_port = Some(2222);
            c.ssh_username = Some("deploy".into());
            c.ssh_private_key = Some("/home/me/.ssh/id_ed25519".into());
        });
        assert_eq!(
            command(&c, 54321, None),
            [
                "ssh",
                "-N",
                "-L",
                "54321:db.internal:3306",
                "-p",
                "2222",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ExitOnForwardFailure=yes",
                "-i",
                "/home/me/.ssh/id_ed25519",
                "deploy@bastion.example.com",
            ]
        );
    }

    #[test]
    fn forwards_to_an_explicit_target_host() {
        let c = conn(|c| {
            c.driver = "pgsql".into();
            c.host = Some("127.0.0.1".into());
            c.port = Some(5432);
            c.ssh_host = Some("vps".into());
        });
        assert_eq!(
            command(&c, 54321, Some("172.18.0.5"))[3],
            "54321:172.18.0.5:5432"
        );
    }

    #[test]
    fn builds_an_ssh_command_without_key_or_username_defaulting_port_22() {
        let c = conn(|c| {
            c.host = Some("db.internal".into());
            c.port = Some(3306);
            c.ssh_host = Some("bastion.example.com".into());
        });
        assert_eq!(
            command(&c, 54321, None),
            [
                "ssh",
                "-N",
                "-L",
                "54321:db.internal:3306",
                "-p",
                "22",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ExitOnForwardFailure=yes",
                "bastion.example.com",
            ]
        );
    }

    #[test]
    fn builds_a_docker_inspect_command_over_the_same_ssh_options() {
        let c = conn(|c| {
            c.port = Some(5432);
            c.ssh_host = Some("vps".into());
            c.ssh_port = Some(2222);
            c.ssh_username = Some("deploy".into());
            c.ssh_private_key = Some("/k".into());
            c.docker_container = Some("pg'x".into());
        });
        let command = docker_inspect_command(&c);
        assert_eq!(
            command[..8],
            [
                "ssh",
                "-p",
                "2222",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-i",
                "/k",
                "deploy@vps"
            ]
        );
        let script = &command[8];
        for part in [
            "docker container inspect -f '{{.Id}}' 'pg'\\''x' 2>/dev/null",
            "docker ps -q --no-trunc -f 'name=^/?pg'\\''x' | head -n 1",
            "echo 'No such container: pg'\\''x' >&2; exit 1",
            "docker network inspect -f \"{{with index .Containers \\\"$c\\\"}}docker_gwbridge={{.IPv4Address}}{{end}}\" docker_gwbridge",
            "docker container inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}' \"$c\"",
        ] {
            assert!(script.contains(part), "{script}\nmissing: {part}");
        }
    }

    #[test]
    fn escapes_regex_metacharacters_in_the_prefix_filter() {
        let c = conn(|c| {
            c.ssh_host = Some("vps".into());
            c.docker_container = Some("app.v2".into());
        });
        assert!(
            docker_inspect_command(&c)
                .last()
                .unwrap()
                .contains("-f 'name=^/?app\\.v2'")
        );
    }

    #[test]
    fn picks_the_host_reachable_container_ip() {
        for (output, ip) in [
            ("bridge=172.17.0.2 ", Some("172.17.0.2")),
            ("coolify=10.0.1.4 app=10.0.2.4 ", Some("10.0.1.4")),
            (
                "pg_net=10.0.1.5 ingress=10.0.0.9 \ndocker_gwbridge=172.18.0.5/16",
                Some("172.18.0.5"),
            ),
            (
                "host= bridge=172.17.0.2 \ndocker_gwbridge=",
                Some("172.17.0.2"),
            ),
            ("host= ", None),
        ] {
            assert_eq!(pick_container_ip(output).as_deref(), ip, "{output}");
        }
    }

    #[test]
    fn explains_why_a_container_could_not_be_resolved() {
        for (stderr, reason) in [
            ("Error: No such object: pg", "not found"),
            (
                "permission denied while trying to connect to the Docker daemon socket",
                "permission denied (is the SSH user in the docker group?)",
            ),
            (
                "",
                "has no IP address (is it attached to a Docker network?)",
            ),
        ] {
            assert_eq!(
                container_unresolved("pg", "vps", stderr),
                format!("Docker container \"pg\" on vps: {reason}")
            );
        }
    }

    /// Runs the remote script against a fake `docker` (exact name unknown, the
    /// prefix filter matches the swarm task), like the PHP test did.
    #[cfg(unix)]
    #[test]
    fn resolves_a_swarm_task_by_name_prefix_through_the_remote_shell() {
        use std::os::unix::fs::PermissionsExt;
        let c = conn(|c| {
            c.ssh_host = Some("vps".into());
            c.docker_container = Some("postgresql_postgresql".into());
        });
        let script = docker_inspect_command(&c).pop().unwrap();
        let bin = std::env::temp_dir().join(format!("db-rust-fake-docker-{}", std::process::id()));
        std::fs::create_dir_all(&bin).unwrap();
        let fake = r#"#!/bin/sh
case "$*" in
  "container inspect -f {{.Id}} postgresql_postgresql") echo "Error: No such container" >&2; exit 1 ;;
  "ps -q --no-trunc -f name=^/?postgresql_postgresql") echo abc123 ;;
  "container inspect -f "*" abc123") echo "pg_net=10.0.1.5 " ;;
  *"index .Containers \"abc123\""*" docker_gwbridge") echo "docker_gwbridge=172.18.0.5/16" ;;
  *) echo "unexpected: $*" >&2; exit 2 ;;
esac
"#;
        std::fs::write(bin.join("docker"), fake).unwrap();
        std::fs::set_permissions(bin.join("docker"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let out = Command::new("sh")
            .args(["-c", &script])
            .env("PATH", path)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stderr), "");
        assert_eq!(
            pick_container_ip(&String::from_utf8_lossy(&out.stdout)).as_deref(),
            Some("172.18.0.5")
        );
    }
}
