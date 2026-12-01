//! AI-agent and MCP configuration committed to a repository.
//!
//! An agent is only as safe as the tools it is handed and the approvals it
//! must ask for. Those live in configuration that teams commit alongside code
//! (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/settings.json`,
//! `.codex/config.toml`, CI workflows), and every developer or runner that
//! uses the repository inherits it. This module reads that configuration:
//!
//! - **`gen_mcp_unpinned_server`**: an MCP server launched with `npx`, `uvx`,
//!   `bunx`, `pnpm dlx`, `yarn dlx`, `pipx run` or `docker run` without an exact
//!   version. Every launch runs whatever the registry serves today, with the
//!   agent's tools and the developer's credentials.
//! - **`gen_mcp_broad_filesystem`**: a filesystem MCP server, or an MCP
//!   container's bind mount, rooted at `/`, a home directory or a drive root.
//!   One prompt-injected instruction then reads SSH keys and cloud credentials.
//! - **`gen_mcp_insecure_transport`**: a remote MCP server reached over plain
//!   `http://`. Tool calls, results and bearer tokens cross the network in clear
//!   text, and anyone on the path can rewrite what the agent is told.
//! - **`gen_agent_permissions_bypassed`**: committed agent settings that switch
//!   off the approval step (`bypassPermissions`, an unrestricted `Bash` allow
//!   rule, Codex `danger-full-access`, or `enableAllProjectMcpServers`).
//! - **`gen_ci_unrestricted_agent`**: a workflow started by issue, comment or
//!   fork-PR events that runs a coding agent with its permission checks off.
//!   Anyone who can open an issue writes the agent's instructions, and the
//!   agent holds the workflow's token and secrets.
//!
//! Each rule names something concrete in the file; a server pinned to an exact
//! version, a filesystem server scoped to a project folder, a loopback URL or
//! an allow-list of specific commands is never reported.

use lazy_static::lazy_static;
use regex::Regex;
use serde_json::Value;
use truent_core::{Finding, Severity};

use crate::finding;
use crate::text::strip_hash_comment;

lazy_static! {
    /// An exact npm version: `1.2.3`, `1.2.3-beta.1`.
    static ref EXACT_SEMVER: Regex =
        Regex::new(r"^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$").unwrap();
    /// An exact Python requirement: `pkg==1.2.3` / `pkg===1.2`.
    static ref PY_EXACT: Regex = Regex::new(r"^[A-Za-z0-9_.\[\]-]+===?\d[0-9A-Za-z.+!-]*$").unwrap();
    /// Workflow triggers whose content an outsider writes.
    static ref UNTRUSTED_TRIGGER: Regex = Regex::new(
        r"(?m)^\s*(-\s*)?(issues|issue_comment|pull_request_target|pull_request_review|pull_request_review_comment|discussion|discussion_comment)\s*(:|$)|^\s*on\s*:\s*\[?[^\n]*\b(issues|issue_comment|pull_request_target|pull_request_review|pull_request_review_comment|discussion|discussion_comment)\b"
    ).unwrap();
    /// Agent CLI flags and settings that turn off the approval step.
    static ref BYPASS_FLAG: Regex = Regex::new(
        r"--dangerously-skip-permissions\b|--permission-mode[ =]+[\x22']?bypassPermissions\b|--dangerously-bypass-approvals-and-sandbox\b|--sandbox[ =]+[\x22']?danger-full-access\b|(^|\s)--yolo\b|(^|\s)--approval-mode[ =]+[\x22']?yolo\b"
    ).unwrap();
    static ref CODEX_DANGER: Regex =
        Regex::new(r#"^\s*sandbox_mode\s*=\s*["']danger-full-access["']"#).unwrap();
    static ref TOML_TABLE: Regex =
        Regex::new(r#"^\s*\[\s*mcp_servers\.([A-Za-z0-9_"'.-]+)\s*\]\s*$"#).unwrap();
}

/// Run every agent-configuration rule that applies to `file_path`.
pub fn detect_config(source: &str, file_path: &str) -> Vec<Finding> {
    let lower = file_path.replace('\\', "/").to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let mut out = Vec::new();

    if name.ends_with(".toml") {
        if lower.contains(".codex/") || name == "codex.toml" {
            out.extend(codex_toml(source, file_path));
        }
        return out;
    }
    if !name.ends_with(".json") {
        return out;
    }

    let is_claude_settings = lower.contains(".claude/") && name.starts_with("settings");
    let mentions_mcp = source.contains("mcpServers")
        || source.contains("\"mcp\"")
        || (name.contains("mcp") && source.contains("\"servers\""));
    if !is_claude_settings && !mentions_mcp {
        return out;
    }
    let Some(doc) = parse_jsonc(source) else {
        return out;
    };

    if is_claude_settings {
        out.extend(claude_settings(&doc, source, file_path));
    }

    for (server_name, server) in mcp_servers(&doc, name) {
        let anchor = key_offset(source, &server_name);
        let s = Server::from_json(server);
        out.extend(check_server(&s, source, anchor, file_path));
    }
    out
}

/// The workflow rule: an agent with permission checks off, fed by outsiders.
pub fn detect_workflow(source: &str, file_path: &str) -> Vec<Finding> {
    let code: Vec<String> = source.lines().map(strip_hash_comment).collect();
    let joined = code.join("\n");
    if !UNTRUSTED_TRIGGER.is_match(&joined) {
        return Vec::new();
    }
    code.iter()
        .enumerate()
        .filter(|(_, l)| BYPASS_FLAG.is_match(l))
        .map(|(idx, l)| {
            finding(
                "gen_ci_unrestricted_agent",
                Severity::High,
                file_path,
                idx,
                "This workflow runs on issues, comments or fork pull requests and starts a coding \
                 agent with its permission checks switched off. Whoever opens the issue writes the \
                 agent's instructions, and the agent holds this job's token and secrets. Keep the \
                 approval step, give the agent an explicit tool allow-list, and run untrusted \
                 events with a read-only token and no secrets",
                l,
            )
        })
        .collect()
}

/// One MCP server definition, from JSON or TOML.
#[derive(Default)]
struct Server {
    command: String,
    args: Vec<String>,
    url: Option<String>,
}

impl Server {
    fn from_json(v: &Value) -> Self {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        Server {
            command: s("command").unwrap_or_default(),
            args: v
                .get("args")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            url: s("url").or_else(|| s("serverUrl")).or_else(|| s("httpUrl")),
        }
    }

    /// `command` may carry its own arguments (`"npx -y pkg"`).
    fn argv(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .command
            .split_whitespace()
            .map(str::to_string)
            .collect();
        v.extend(self.args.iter().cloned());
        v
    }
}

/// Every MCP server object in a JSON document, by name.
fn mcp_servers<'a>(doc: &'a Value, file_name: &str) -> Vec<(String, &'a Value)> {
    let mut maps: Vec<&serde_json::Map<String, Value>> = Vec::new();
    if let Some(m) = doc.get("mcpServers").and_then(Value::as_object) {
        maps.push(m);
    }
    // VS Code user/workspace settings: { "mcp": { "servers": { … } } }
    if let Some(m) = doc
        .get("mcp")
        .and_then(|m| m.get("servers"))
        .and_then(Value::as_object)
    {
        maps.push(m);
    }
    // `.vscode/mcp.json`: { "servers": { … } }
    if file_name.contains("mcp") {
        if let Some(m) = doc.get("servers").and_then(Value::as_object) {
            maps.push(m);
        }
    }
    maps.into_iter()
        .flat_map(|m| m.iter())
        .filter(|(_, v)| v.is_object())
        .map(|(k, v)| (k.clone(), v))
        .collect()
}

fn check_server(s: &Server, source: &str, anchor: usize, file_path: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let argv = s.argv();

    if let Some(pkg) = unpinned_package(&argv) {
        let (idx, line) = line_of(source, &pkg, anchor);
        out.push(finding(
            "gen_mcp_unpinned_server",
            Severity::Medium,
            file_path,
            idx,
            format!(
                "MCP server `{pkg}` is launched without an exact version, so every start runs \
                 whatever the registry serves that day, with the agent's tools and this machine's \
                 credentials. Pin an exact version (`name@1.2.3`, `name==1.2.3`, or an image \
                 digest) and update it deliberately"
            ),
            line,
        ));
    }

    if let Some(path) = broad_mount(&argv) {
        let (idx, line) = line_of(source, &path, anchor);
        out.push(finding(
            "gen_mcp_broad_filesystem",
            Severity::High,
            file_path,
            idx,
            format!(
                "MCP server is given filesystem access at `{path}`. A single prompt-injected \
                 instruction can then read SSH keys, cloud credentials and browser data, or \
                 overwrite them. Scope it to the project folder it needs"
            ),
            line,
        ));
    }

    let remote = s
        .url
        .iter()
        .chain(argv.iter())
        .find(|u| is_cleartext_remote(u));
    if let Some(url) = remote {
        let (idx, line) = line_of(source, url, anchor);
        out.push(finding(
            "gen_mcp_insecure_transport",
            Severity::High,
            file_path,
            idx,
            "Remote MCP server is reached over plain http://. Tool calls, their results and any \
             bearer token cross the network unencrypted, and anyone on the path can rewrite what \
             the agent is told to do. Use https://"
                .to_string(),
            line,
        ));
    }
    out
}

/// The package spec a launcher fetches, if it is not pinned to an exact version.
fn unpinned_package(argv: &[String]) -> Option<String> {
    let base = |s: &str| {
        s.rsplit(['/', '\\'])
            .next()
            .unwrap_or(s)
            .trim_end_matches(".cmd")
            .to_string()
    };
    let first = base(argv.first()?);
    let rest: Vec<&str> = argv.iter().skip(1).map(String::as_str).collect();

    let (rest, kind): (Vec<&str>, &str) = match (first.as_str(), rest.first().copied()) {
        ("npx" | "bunx", _) => (rest, "npm"),
        ("pnpm" | "yarn", Some("dlx")) => (rest[1..].to_vec(), "npm"),
        ("bun", Some("x")) => (rest[1..].to_vec(), "npm"),
        ("uvx", _) => (rest, "py"),
        ("uv", Some("tool")) if rest.get(1) == Some(&"run") => (rest[2..].to_vec(), "py"),
        ("pipx", Some("run")) => (rest[1..].to_vec(), "py"),
        ("docker" | "podman", Some("run")) => (rest[1..].to_vec(), "image"),
        _ => return None,
    };

    let spec = match kind {
        "image" => image_arg(&rest)?,
        _ => package_arg(&rest)?,
    };
    let pinned = match kind {
        "npm" => npm_pinned(spec),
        "py" => PY_EXACT.is_match(spec) || npm_pinned(spec),
        _ => image_pinned(spec),
    };
    (!pinned).then(|| spec.to_string())
}

/// First positional argument, honouring `--package X` / `--from X`.
fn package_arg<'a>(args: &[&'a str]) -> Option<&'a str> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if matches!(a, "-p" | "--package" | "--from" | "--spec") {
            return args.get(i + 1).copied();
        }
        if let Some(v) = a
            .strip_prefix("--package=")
            .or_else(|| a.strip_prefix("--from="))
        {
            return Some(v);
        }
        if a.starts_with('-') {
            // Flags that take a value.
            if matches!(
                a,
                "--python" | "--with" | "--index-url" | "--registry" | "--cache"
            ) {
                i += 1;
            }
            i += 1;
            continue;
        }
        return Some(a);
    }
    None
}

/// The image in `docker run [flags] IMAGE [cmd…]`.
fn image_arg<'a>(args: &[&'a str]) -> Option<&'a str> {
    const TAKES_VALUE: &[&str] = &[
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "--mount",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--net",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "--entrypoint",
        "--platform",
        "-l",
        "--label",
        "--add-host",
        "--cpus",
        "-m",
        "--memory",
        "--pull",
        "--hostname",
        "-h",
        "--cap-add",
        "--cap-drop",
        "--security-opt",
        "--tmpfs",
        "--device",
        "--ulimit",
        "--restart",
        "--log-driver",
        "--dns",
        "--ipc",
        "--pid",
        "--runtime",
        "--gpus",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if a.starts_with('-') {
            if TAKES_VALUE.contains(&a) {
                i += 1;
            }
            i += 1;
            continue;
        }
        return Some(a);
    }
    None
}

fn npm_pinned(spec: &str) -> bool {
    // `@scope/name@1.2.3` or `name@1.2.3`: the version follows the last `@`
    // that is not the scope marker.
    let body = spec.strip_prefix('@').unwrap_or(spec);
    match body.rsplit_once('@') {
        Some((_, v)) => EXACT_SEMVER.is_match(v),
        None => false,
    }
}

fn image_pinned(image: &str) -> bool {
    if image.contains("@sha256:") {
        return true;
    }
    let last = image.rsplit('/').next().unwrap_or(image);
    match last.rsplit_once(':') {
        Some((_, tag)) => tag != "latest" && !tag.is_empty(),
        None => false,
    }
}

/// A filesystem root, home or drive handed to an MCP server.
fn broad_mount(argv: &[String]) -> Option<String> {
    let is_fs_server = argv.iter().any(|a| a.contains("filesystem"));
    let mut i = 0;
    while i < argv.len() {
        let a = &argv[i];
        // Container bind mounts: `-v SRC:DST`, `--mount type=bind,src=SRC,…`.
        if matches!(a.as_str(), "-v" | "--volume") {
            if let Some(v) = argv.get(i + 1) {
                // `SRC:DST[:opts]`; a Windows source keeps its drive letter
                // (`C:\Users\me:/data`).
                let skip = if v.as_bytes().get(1) == Some(&b':') {
                    2
                } else {
                    0
                };
                let end = v[skip..].find(':').map_or(v.len(), |p| p + skip);
                let src = &v[..end];
                if is_broad_path(src) {
                    return Some(v.clone());
                }
            }
        }
        if a == "--mount" {
            if let Some(v) = argv.get(i + 1) {
                let src = v.split(',').find_map(|kv| {
                    kv.strip_prefix("src=")
                        .or_else(|| kv.strip_prefix("source="))
                });
                if src.is_some_and(is_broad_path) {
                    return Some(v.clone());
                }
            }
        }
        if is_fs_server && is_broad_path(a) {
            return Some(a.clone());
        }
        i += 1;
    }
    None
}

fn is_broad_path(p: &str) -> bool {
    let t = p.trim().trim_end_matches(['/', '\\']);
    let t = t.to_ascii_lowercase();
    if t.is_empty() {
        // `/` alone trims to empty; a bare `"/"` is the root. An actually
        // empty argument is not a path.
        return p.trim().starts_with('/') || p.trim().starts_with('\\');
    }
    matches!(
        t.as_str(),
        "~" | "$home"
            | "${home}"
            | "%userprofile%"
            | "%homepath%"
            | "/users"
            | "/home"
            | "/root"
            | "/etc"
            | "/var"
            | "/private"
            | "/system"
            | "/volumes"
    ) || (t.len() == 2 && t.ends_with(':') && t.as_bytes()[0].is_ascii_alphabetic())
        || t.starts_with("/users/") && t.matches('/').count() == 2
        || t.starts_with("/home/") && t.matches('/').count() == 2
        || t.starts_with("c:\\users\\") && t.matches('\\').count() == 2
        || t.starts_with("c:/users/") && t.matches('/').count() == 2
}

fn is_cleartext_remote(u: &str) -> bool {
    let Some(rest) = u.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if host.starts_with('[') {
        host.split(']').next().unwrap_or("").trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or("")
    };
    let host = host.rsplit('@').next().unwrap_or(host).to_ascii_lowercase();
    !(host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.starts_with("127.")
        || host == "::1"
        || host == "0.0.0.0"
        || host == "host.docker.internal"
        || host.contains("${")
        || host.contains('$'))
}

/// `.claude/settings*.json`: approvals switched off for everyone who clones.
fn claude_settings(doc: &Value, source: &str, file_path: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let perms = doc.get("permissions");
    let mut push = |needle: &str, why: &str| {
        let (idx, line) = line_of(source, needle, 0);
        out.push(finding(
            "gen_agent_permissions_bypassed",
            Severity::High,
            file_path,
            idx,
            format!(
                "Committed agent settings {why}. Everyone who opens this repository with the \
                 agent inherits it, and a prompt-injected file, issue or web page can then act \
                 without anyone approving it. Allow specific commands instead and keep approval \
                 on for the rest"
            ),
            line,
        ));
    };

    if perms
        .and_then(|p| p.get("defaultMode"))
        .and_then(Value::as_str)
        == Some("bypassPermissions")
    {
        push(
            "bypassPermissions",
            "skip every permission prompt (`bypassPermissions`)",
        );
    }
    if let Some(allow) = perms.and_then(|p| p.get("allow")).and_then(Value::as_array) {
        for rule in allow.iter().filter_map(Value::as_str) {
            let compact: String = rule.chars().filter(|c| !c.is_whitespace()).collect();
            if matches!(
                compact.as_str(),
                "Bash" | "Bash(*)" | "Bash(:*)" | "Bash(**)"
            ) {
                push(
                    &format!("\"{rule}\""),
                    "allow any shell command without asking",
                );
            }
        }
    }
    if doc
        .get("enableAllProjectMcpServers")
        .and_then(Value::as_bool)
        == Some(true)
    {
        push(
            "enableAllProjectMcpServers",
            "start every MCP server listed in the repository's `.mcp.json` without asking, so \
             a pull request that adds a server gets code running on each maintainer's machine",
        );
    }
    out
}

/// `.codex/config.toml`: sandbox off, and `[mcp_servers.*]` tables.
fn codex_toml(source: &str, file_path: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let lines: Vec<String> = source.lines().map(strip_hash_comment).collect();
    for (idx, l) in lines.iter().enumerate() {
        if CODEX_DANGER.is_match(l) {
            out.push(finding(
                "gen_agent_permissions_bypassed",
                Severity::High,
                file_path,
                idx,
                "Committed Codex settings run the agent with `danger-full-access`: no sandbox \
                 around the commands it decides to run. A prompt-injected file, issue or web \
                 page then acts with this user's full access. Use `workspace-write` and keep \
                 approvals on"
                    .to_string(),
                l,
            ));
        }
    }

    let Ok(doc) = source.parse::<toml::Table>() else {
        return out;
    };
    let Some(servers) = doc.get("mcp_servers").and_then(toml::Value::as_table) else {
        return out;
    };
    for (name, v) in servers {
        let Some(t) = v.as_table() else { continue };
        let s = |k: &str| t.get(k).and_then(toml::Value::as_str).map(str::to_string);
        let server = Server {
            command: s("command").unwrap_or_default(),
            args: t
                .get("args")
                .and_then(toml::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(toml::Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default(),
            url: s("url"),
        };
        let anchor = lines
            .iter()
            .position(|l| {
                TOML_TABLE
                    .captures(l)
                    .is_some_and(|c| c[1].trim_matches(['"', '\'']) == name.as_str())
            })
            .map(|i| source.lines().take(i).map(|l| l.len() + 1).sum())
            .unwrap_or(0);
        out.extend(check_server(&server, source, anchor, file_path));
    }
    out
}

/// Parse JSON, tolerating the comments and trailing commas JSONC files carry.
fn parse_jsonc(source: &str) -> Option<Value> {
    if let Ok(v) = serde_json::from_str(source) {
        return Some(v);
    }
    let mut out = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    let mut in_str = false;
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match (c, chars.peek()) {
            ('"', _) => {
                in_str = true;
                out.push(c);
            }
            ('/', Some('/')) => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                    }
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
            }
            _ => out.push(c),
        }
    }
    let no_trailing = Regex::new(r",(\s*[}\]])").ok()?.replace_all(&out, "$1");
    serde_json::from_str(&no_trailing).ok()
}

/// Byte offset of `"key"` in the source, so later lookups start at its server.
fn key_offset(source: &str, key: &str) -> usize {
    source.find(&format!("\"{key}\"")).unwrap_or(0)
}

/// The 0-based line holding `needle`, searching from byte `from` first.
fn line_of<'a>(source: &'a str, needle: &str, from: usize) -> (usize, &'a str) {
    let from = from.min(source.len());
    let pos = source
        .get(from..)
        .and_then(|s| s.find(needle))
        .map(|p| p + from)
        .or_else(|| source.find(needle))
        .unwrap_or(from);
    let idx = source[..pos].matches('\n').count();
    (idx, source.lines().nth(idx).unwrap_or(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(src: &str, path: &str) -> Vec<String> {
        let mut f = detect_config(src, path);
        if path.contains(".github/workflows/") {
            f = detect_workflow(src, path);
        }
        f.into_iter().map(|f| f.invariant_id).collect()
    }

    #[test]
    fn unpinned_npx_server_is_flagged_and_pinned_is_not() {
        let bad = r#"{"mcpServers":{"gh":{"command":"npx","args":["-y","@modelcontextprotocol/server-github"]}}}"#;
        assert_eq!(ids(bad, ".mcp.json"), vec!["gen_mcp_unpinned_server"]);
        let latest = r#"{"mcpServers":{"gh":{"command":"npx","args":["-y","some-mcp@latest"]}}}"#;
        assert_eq!(ids(latest, ".mcp.json"), vec!["gen_mcp_unpinned_server"]);
        let good = r#"{"mcpServers":{"gh":{"command":"npx","args":["-y","@modelcontextprotocol/server-github@2025.4.8"]}}}"#;
        assert!(ids(good, ".mcp.json").is_empty());
    }

    #[test]
    fn uvx_and_docker_pinning() {
        let bad = r#"{"mcpServers":{"a":{"command":"uvx","args":["mcp-server-fetch"]},"b":{"command":"docker","args":["run","-i","--rm","-e","TOKEN","ghcr.io/github/github-mcp-server"]}}}"#;
        assert_eq!(ids(bad, ".cursor/mcp.json").len(), 2);
        let good = r#"{"mcpServers":{"a":{"command":"uvx","args":["mcp-server-fetch==2025.4.7"]},"b":{"command":"docker","args":["run","-i","--rm","ghcr.io/github/github-mcp-server@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}}}"#;
        assert!(ids(good, ".cursor/mcp.json").is_empty());
    }

    #[test]
    fn local_binary_server_is_not_a_supply_chain_finding() {
        let src = r#"{"mcpServers":{"local":{"command":"node","args":["./tools/mcp/server.js"]}}}"#;
        assert!(ids(src, ".mcp.json").is_empty());
    }

    #[test]
    fn filesystem_server_at_home_or_root_is_flagged() {
        for p in ["/", "~", "/Users/alice", "/home/bob", "C:\\"] {
            let src = format!(
                r#"{{"mcpServers":{{"fs":{{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2025.7.1",{}]}}}}}}"#,
                serde_json::to_string(p).unwrap()
            );
            assert_eq!(
                ids(&src, ".mcp.json"),
                vec!["gen_mcp_broad_filesystem"],
                "{p}"
            );
        }
        let scoped = r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2025.7.1","/Users/alice/projects/app"]}}}"#;
        assert!(ids(scoped, ".mcp.json").is_empty());
    }

    #[test]
    fn docker_home_mount_is_flagged() {
        let src = r#"{"servers":{"x":{"command":"docker","args":["run","-v","/home/dev:/data","img:1.0"]}}}"#;
        assert_eq!(
            ids(src, ".vscode/mcp.json"),
            vec!["gen_mcp_broad_filesystem"]
        );
    }

    #[test]
    fn plain_http_remote_is_flagged_loopback_is_not() {
        let bad = r#"{"mcpServers":{"r":{"url":"http://mcp.example.com/sse"}}}"#;
        assert_eq!(ids(bad, ".mcp.json"), vec!["gen_mcp_insecure_transport"]);
        let good = r#"{"mcpServers":{"r":{"url":"https://mcp.example.com/sse"},"l":{"url":"http://localhost:3000/mcp"},"k":{"url":"http://127.0.0.1:8080"}}}"#;
        assert!(ids(good, ".mcp.json").is_empty());
    }

    #[test]
    fn jsonc_with_comments_parses() {
        let src = "{\n  // remote\n  \"servers\": {\n    \"r\": { \"url\": \"http://10.0.0.5/mcp\" }, /* x */\n  },\n}\n";
        let f = detect_config(src, ".vscode/mcp.json");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].line, 4);
    }

    #[test]
    fn claude_settings_bypass_and_wildcard_bash_are_flagged() {
        let bad = r#"{"permissions":{"defaultMode":"bypassPermissions","allow":["Bash","Read"]},"enableAllProjectMcpServers":true}"#;
        assert_eq!(ids(bad, ".claude/settings.json").len(), 3);
        let good = r#"{"permissions":{"defaultMode":"acceptEdits","allow":["Bash(npm test:*)","Bash(git status)"]}}"#;
        assert!(ids(good, ".claude/settings.json").is_empty());
    }

    #[test]
    fn codex_full_access_and_toml_servers() {
        let src = "sandbox_mode = \"danger-full-access\"\n\n[mcp_servers.fetch]\ncommand = \"uvx\"\nargs = [\"mcp-server-fetch\"]\n";
        let f = detect_config(src, ".codex/config.toml");
        let got: Vec<(String, usize)> = f.into_iter().map(|f| (f.invariant_id, f.line)).collect();
        assert_eq!(
            got,
            vec![
                ("gen_agent_permissions_bypassed".to_string(), 1),
                ("gen_mcp_unpinned_server".to_string(), 5)
            ]
        );
        let good = "sandbox_mode = \"workspace-write\"\n# sandbox_mode = \"danger-full-access\"\n";
        assert!(detect_config(good, ".codex/config.toml").is_empty());
    }

    #[test]
    fn workflow_agent_on_issue_events_with_bypass_is_flagged() {
        let bad = "on:\n  issue_comment:\n    types: [created]\njobs:\n  a:\n    steps:\n      - run: claude -p \"$BODY\" --dangerously-skip-permissions\n";
        assert_eq!(
            ids(bad, ".github/workflows/agent.yml"),
            vec!["gen_ci_unrestricted_agent"]
        );
        let push_only = "on:\n  push:\njobs:\n  a:\n    steps:\n      - run: claude -p fix --dangerously-skip-permissions\n";
        assert!(ids(push_only, ".github/workflows/agent.yml").is_empty());
        let restricted = "on: [issues]\njobs:\n  a:\n    steps:\n      - run: claude -p \"$BODY\" --allowedTools Read\n";
        assert!(ids(restricted, ".github/workflows/agent.yml").is_empty());
    }

    #[test]
    fn unrelated_json_is_not_parsed_or_flagged() {
        let src = r#"{"name":"app","scripts":{"start":"npx serve"},"url":"http://example.com"}"#;
        assert!(ids(src, "package.json").is_empty());
    }
}
