//! Agent tool handlers that trust their arguments.
//!
//! A tool's arguments are chosen by a language model, and the model's choices
//! are steered by everything it reads: a prompt-injected page, email or file
//! can make it call `read_file(path="../../.ssh/id_rsa")` or
//! `run_sql(query="DROP TABLE users")`. A handler written as if its arguments
//! came from the application's own code turns prompt injection into SQL
//! injection, command execution, path traversal or SSRF.
//!
//! **`gen_agent_tool_unvalidated_input`** reports a tool handler parameter
//! that reaches one of those operations without a check in between:
//!
//! - Python: functions under `@tool`, `@function_tool`, `@<server>.tool(…)`
//!   (MCP `FastMCP`, LangChain, OpenAI Agents SDK, CrewAI, smolagents).
//! - JavaScript/TypeScript: `execute` handlers in `tool({ … })` (AI SDK) and
//!   callbacks given to `server.tool(…)` / `server.registerTool(…)` (MCP SDK).
//!
//! A guard on the argument clears it: an allow-list membership test, a path
//! containment check (`is_relative_to`, `startswith`, `commonpath`), a regex
//! match, or a numeric conversion. Parameterised SQL (the value in the second
//! argument) is not reported.
//!
//! Intraprocedural and lexical like [`crate::taint`]; findings are leads.

use lazy_static::lazy_static;
use regex::Regex;
use std::collections::HashSet;
use truent_core::{Finding, Severity};

use crate::text::{code_lines_hash, code_lines_slash};
use crate::{finding, FileKind};

struct Sink {
    call: &'static Regex,
    what: &'static str,
    /// Only the first argument is dangerous (query/path/URL/command string).
    first_only: bool,
}

lazy_static! {
    static ref IDENT: Regex = Regex::new(r"[A-Za-z_$][A-Za-z0-9_$]*").unwrap();
    static ref ASSIGN: Regex = Regex::new(
        r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*[A-Za-z_][\w\[\], |.]*)?\s*=([^=].*)$"
    ).unwrap();

    // ---- Python ---------------------------------------------------------
    static ref PY_TOOL_DECO: Regex = Regex::new(
        r"^\s*@(\w+\.)*(tool|function_tool)\b\s*(\(.*)?$"
    ).unwrap();
    static ref PY_DEF: Regex = Regex::new(r"^(\s*)(async\s+)?def\s+\w+\s*\((.*)$").unwrap();
    static ref PY_GUARD: Regex = Regex::new(
        r"^\s*(if|elif|assert)\b.*(\bnot\s+in\b|\bin\s+[A-Z_][A-Z0-9_]*\b|\bin\s+\{|\bin\s+\(|\bin\s+\[|\.is_relative_to\s*\(|\.startswith\s*\(|commonpath\s*\(|re\.(fullmatch|match)\s*\(|\.fullmatch\s*\(|\.match\s*\(|\.isdigit\s*\(|\.isalnum\s*\(|\.isidentifier\s*\(|is_safe|is_allowed|validate)"
    ).unwrap();
    static ref PY_SAN: Regex = Regex::new(
        r"^\s*(int|float|bool|uuid\.UUID)\s*\(|\bshlex\.quote\s*\(|\bsecure_filename\s*\(|\bvalidate\w*\s*\(|\bsafe_\w+\s*\(|^\s*[A-Z][A-Z0-9_]*\s*(\[|\.get\s*\()"
    ).unwrap();
    static ref PY_SQL: Regex = Regex::new(r"\.(execute|executemany|executescript|raw)\s*\(|\btext\s*\(").unwrap();
    static ref PY_CMD: Regex = Regex::new(r"\b(os\.system|os\.popen|subprocess\.(run|call|Popen|check_output|check_call)|asyncio\.create_subprocess_shell)\s*\(").unwrap();
    static ref PY_EVAL: Regex = Regex::new(r"(^|[^\w.])(eval|exec)\s*\(").unwrap();
    static ref PY_FILE: Regex = Regex::new(
        r"(^|[^\w.])open\s*\(|\b(Path|pathlib\.Path)\s*\(|\bos\.(remove|unlink|rmdir|rename|makedirs|listdir|scandir|walk)\s*\(|\bshutil\.(rmtree|copy|copy2|copyfile|move|copytree)\s*\(|\baiofiles\.open\s*\("
    ).unwrap();
    static ref PY_HTTP: Regex = Regex::new(
        r"\b(requests|httpx)\.(get|post|put|patch|delete|head|request)\s*\(|\burlopen\s*\(|\b(client|session|http_client)\.(get|post|put|delete|request)\s*\("
    ).unwrap();

    // ---- JavaScript / TypeScript ----------------------------------------
    /// `execute: async ({ a, b }) =>`, `execute: async (args) =>`,
    /// `execute({ a }) {`, and MCP `server.tool("x", …, async ({ a }) =>`.
    static ref JS_EXECUTE: Regex = Regex::new(
        r"\bexecute\s*(:\s*(async\s*)?(function\s*)?|\s*)\(([^)]*)\)\s*(=>|\{)"
    ).unwrap();
    static ref JS_SERVER_TOOL: Regex = Regex::new(
        r"\.(tool|registerTool)\s*\(.*(async\s*)?\(([^()]*)\)\s*=>"
    ).unwrap();
    static ref JS_SERVER_TOOL_OPEN: Regex = Regex::new(r"\.(tool|registerTool)\s*\(\s*(['\x22`]|$)").unwrap();
    static ref JS_ARROW: Regex = Regex::new(r"(async\s*)?\(([^()]*)\)\s*=>").unwrap();
    static ref JS_GUARD: Regex = Regex::new(
        r"^\s*(if|else\s+if)\b.*(\.includes\s*\(|\.has\s*\(|\.startsWith\s*\(|\.test\s*\(|\.match\s*\(|isSafe|isAllowed|validate|path\.relative\s*\(|\bin\s+[A-Z_][A-Z0-9_]*)"
    ).unwrap();
    static ref JS_SAN: Regex = Regex::new(
        r"^\s*(await\s+)?(parseInt|parseFloat|Number|Boolean)\s*\(|\bvalidate\w*\s*\(|\bsafe\w*\s*\(|\.parse\s*\(|^\s*[A-Z][A-Z0-9_]*\s*\["
    ).unwrap();
    static ref JS_SQL: Regex = Regex::new(r"\.(query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(|\bsql\.unsafe\s*\(").unwrap();
    static ref JS_CMD: Regex = Regex::new(r"(^|[^\w.])(exec|execSync)\s*\(|\b(spawn|spawnSync|execFile)\s*\([^)]*shell\s*:\s*true").unwrap();
    static ref JS_EVAL: Regex = Regex::new(r"(^|[^\w.])eval\s*\(|new\s+Function\s*\(|\bvm\.(runInNewContext|runInThisContext|runInContext)\s*\(").unwrap();
    static ref JS_FILE: Regex = Regex::new(
        r"\bfs(\.promises)?\.(readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|readdir|readdirSync|createReadStream|createWriteStream|rename|copyFile)\s*\(|(^|[^\w.])(readFile|writeFile|unlink|rm|readdir|appendFile)\s*\("
    ).unwrap();
    static ref JS_HTTP: Regex = Regex::new(r"(^|[^\w.])fetch\s*\(|\baxios(\.(get|post|put|delete|request))?\s*\(|\bgot(\.(get|post))?\s*\(").unwrap();

    /// A value leaving the handler: `return …`, or an arrow body `=> ({ … })`.
    static ref RETURN: Regex = Regex::new(r"^\s*return\b|=>\s*\(?\s*\{|=>\s*[A-Za-z_$`]").unwrap();
    static ref JS_TOOL_CALL: Regex =
        Regex::new(r"(^|[^\w.])tool\s*\(|\.(tool|registerTool)\s*\(").unwrap();

    // ---- Irreversible actions and approval ------------------------------
    /// An approval step on this tool: in its handler or its definition.
    static ref TOOL_APPROVAL: Regex = Regex::new(
        r"(?i)\binterrupt\s*\(|needs_?approval|requires?_?approval|\bconfirm\w*\s*\(|\bapprov\w*\s*\(|\bask_?human\w*\s*\(|human_?approval|\belicit\w*\s*\(|(^|[^\w.])input\s*\(|\bprompt_?user\s*\("
    ).unwrap();
    /// Approval enforced for every tool, at the agent or graph level.
    static ref FILE_APPROVAL: Regex = Regex::new(
        r"\binterrupt_(before|after)\s*=|\binterruptBefore\b|\bHumanInTheLoopMiddleware\b|\bhumanInTheLoopMiddleware\b|\bHumanApprovalCallbackHandler\b|\bhuman_input\s*=\s*True\b"
    ).unwrap();
    static ref DEPLOY_CMD: &'static str =
        r#"["'`][^"'`]*\b(git\s+push|terraform\s+(apply|destroy)|kubectl\s+(apply|delete)|helm\s+(install|upgrade|uninstall)|vercel\s+(deploy\s+)?--prod|fly\s+deploy)\b"#;
    static ref SQL_DESTROY: &'static str =
        r#"["'`][^"'`]*\b(DELETE\s+FROM|DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+)"#;
    static ref PY_ACTIONS: Vec<(Regex, &'static str)> = vec![
        (Regex::new(r"\bstripe\.(Refund|PaymentIntent|Charge|Transfer|Payout|Subscription|Invoice)\.(create|cancel|delete|modify|pay)\s*\(|\.(refunds|payment_intents|transfers|payouts|charges)\.(create|cancel)\s*\(|\b(send_raw_transaction|send_transaction|sign_and_send\w*)\s*\(|\.transact\s*\(").unwrap(), "moves money"),
        (Regex::new(r"\.(sendmail|send_message|send_email|send_raw_email|send_templated_email)\s*\(|\bresend\.Emails\.send\s*\(|\bsg\.send\s*\(|\.messages\.create\s*\(.*\bto\s*=|\.chat_postMessage\s*\(").unwrap(), "sends email or messages"),
        (Regex::new(&format!(r"\b(shutil\.rmtree|os\.remove|os\.unlink|os\.rmdir)\s*\(|\.(delete_object|delete_objects|delete_bucket|terminate_instances|delete_db_instance|delete_table|delete_user|delete_repo)\s*\(|{}", *SQL_DESTROY)).unwrap(), "deletes data or resources"),
        (Regex::new(*DEPLOY_CMD).unwrap(), "deploys code or changes infrastructure"),
    ];
    static ref JS_ACTIONS: Vec<(Regex, &'static str)> = vec![
        (Regex::new(r"\bstripe\.(refunds|paymentIntents|charges|transfers|payouts|subscriptions)\.(create|cancel|del)\s*\(|\.sendTransaction\s*\(|\bsignAndSendTransaction\s*\(|\bwriteContract\s*\(").unwrap(), "moves money"),
        (Regex::new(r"\.sendMail\s*\(|\bresend\.emails\.send\s*\(|\bsgMail\.send\s*\(|\bSendEmailCommand\b|\.messages\.create\s*\(\s*\{[^}]*\bto\s*:|\bchat\.postMessage\s*\(").unwrap(), "sends email or messages"),
        (Regex::new(&format!(r"\bfs(\.promises)?\.(rm|rmdir|unlink)(Sync)?\s*\(|(^|[^\w.])(rm|unlink)\s*\(|\b(DeleteObjectCommand|DeleteObjectsCommand|DeleteBucketCommand|TerminateInstancesCommand|DeleteDBInstanceCommand)\b|\.deleteMany\s*\(|{}", *SQL_DESTROY)).unwrap(), "deletes data or resources"),
        (Regex::new(*DEPLOY_CMD).unwrap(), "deploys code or changes infrastructure"),
    ];

    static ref PY_SINKS: Vec<Sink> = vec![
        Sink { call: &PY_SQL, what: "a SQL query", first_only: true },
        Sink { call: &PY_CMD, what: "a shell command", first_only: true },
        Sink { call: &PY_EVAL, what: "the interpreter (eval/exec)", first_only: true },
        Sink { call: &PY_FILE, what: "a filesystem path", first_only: true },
        Sink { call: &PY_HTTP, what: URL_SINK, first_only: true },
    ];
    static ref JS_SINKS: Vec<Sink> = vec![
        Sink { call: &JS_SQL, what: "a SQL query", first_only: true },
        Sink { call: &JS_CMD, what: "a shell command", first_only: true },
        Sink { call: &JS_EVAL, what: "the interpreter (eval)", first_only: true },
        Sink { call: &JS_FILE, what: "a filesystem path", first_only: true },
        Sink { call: &JS_HTTP, what: URL_SINK, first_only: true },
    ];
}

const URL_SINK: &str = "an outbound request URL";

/// A URL literal whose scheme and host are written out in full.
fn fixed_host(arg: &str) -> bool {
    let t = arg.trim().trim_start_matches(['f', 'F']);
    let t = t.trim_start_matches(['"', '\'', '`']);
    let Some(rest) = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest
        .split(['/', '?', '#', '"', '\'', '`'])
        .next()
        .unwrap_or("");
    !host.is_empty() && !host.contains('{') && !host.contains('$')
}

/// Parameters that are framework plumbing, not model-chosen values.
const PLUMBING: &[&str] = &[
    "self",
    "cls",
    "ctx",
    "context",
    "run_context",
    "wrapper",
    "config",
    "runtime",
    "state",
    "tool_call_id",
    "options",
    "extra",
    "signal",
    "abortSignal",
    "toolCallId",
    "messages",
];

/// Detect tool handlers that pass unvalidated arguments to a dangerous sink.
pub fn detect(source: &str, file_path: &str, kind: FileKind) -> Vec<Finding> {
    match kind {
        FileKind::Python => {
            if !source.contains("tool") {
                return Vec::new();
            }
            let lines = code_lines_hash(source);
            let file_approval = FILE_APPROVAL.is_match(source);
            python_tools(&lines)
                .into_iter()
                .flat_map(|t| {
                    let mut f = unapproved(&lines, &t, &PY_ACTIONS, file_approval, file_path);
                    f.extend(secret_return(&lines, &t, FileKind::Python, file_path));
                    f.extend(scan_body(
                        &lines, t.params, t.body, &PY_GUARD, &PY_SAN, &PY_SINKS, file_path,
                    ));
                    f
                })
                .collect()
        }
        FileKind::JavaScript => {
            if !(source.contains("execute")
                || source.contains(".tool(")
                || source.contains("registerTool"))
            {
                return Vec::new();
            }
            let lines = code_lines_slash(source);
            let file_approval = FILE_APPROVAL.is_match(source);
            js_tools(&lines)
                .into_iter()
                .flat_map(|t| {
                    let mut f = unapproved(&lines, &t, &JS_ACTIONS, file_approval, file_path);
                    f.extend(secret_return(&lines, &t, FileKind::JavaScript, file_path));
                    f.extend(scan_body(
                        &lines, t.params, t.body, &JS_GUARD, &JS_SAN, &JS_SINKS, file_path,
                    ));
                    f
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// `(parameter names, body line range)` for every decorated Python tool.
/// One discovered tool handler.
struct Tool {
    /// Model-chosen parameter names.
    params: HashSet<String>,
    /// The whole definition: decorators or the `tool({`/`server.tool(` call.
    def: std::ops::Range<usize>,
    /// The handler body.
    body: std::ops::Range<usize>,
}

fn python_tools(lines: &[String]) -> Vec<Tool> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if !PY_TOOL_DECO.is_match(&lines[i]) {
            i += 1;
            continue;
        }
        // Skip further decorators to the `def`.
        let mut d = i + 1;
        while d < lines.len() && lines[d].trim_start().starts_with('@') {
            d += 1;
        }
        let Some(c) = lines.get(d).and_then(|l| PY_DEF.captures(l)) else {
            i += 1;
            continue;
        };
        let indent = c[1].len();
        // The signature may span lines; collect until the closing `):`.
        let mut sig = c[3].to_string();
        let mut s = d;
        while !sig.contains("):")
            && !sig.trim_end().ends_with(':')
            && s + 1 < lines.len()
            && s - d < 30
        {
            s += 1;
            sig.push(' ');
            sig.push_str(lines[s].trim());
        }
        let params = py_params(&sig);
        // Body: following lines indented deeper than the `def`.
        let start = s + 1;
        let mut end = start;
        while end < lines.len() {
            let l = &lines[end];
            if !l.trim().is_empty() && l.len() - l.trim_start().len() <= indent {
                break;
            }
            end += 1;
        }
        out.push(Tool {
            params,
            def: i..end,
            body: start..end,
        });
        i = end.max(i + 1);
    }
    out
}

fn py_params(sig: &str) -> HashSet<String> {
    let inner = sig.split("):").next().unwrap_or(sig);
    let mut depth = 0i32;
    let mut parts = Vec::new();
    let mut cur = String::new();
    for ch in inner.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(ch);
    }
    parts.push(cur);
    parts
        .iter()
        .filter_map(|p| {
            let p = p.trim().trim_start_matches('*');
            let name = p.split([':', '=']).next()?.trim();
            let ty = p.split(':').nth(1).unwrap_or("");
            // Framework context objects are typed, whatever they are called.
            if ty.contains("Context") || ty.contains("RunContextWrapper") || ty.contains("Config") {
                return None;
            }
            (!name.is_empty() && !PLUMBING.contains(&name) && IDENT.is_match(name))
                .then(|| name.to_string())
        })
        .collect()
}

/// Every JS/TS tool handler.
fn js_tools(lines: &[String]) -> Vec<Tool> {
    let mut out = Vec::new();
    let mut in_server_tool = 0usize;
    for (i, line) in lines.iter().enumerate() {
        if JS_SERVER_TOOL_OPEN.is_match(line) {
            // The callback may be a few lines below the name and schema.
            in_server_tool = 12;
        }
        let params = if let Some(c) = JS_EXECUTE.captures(line) {
            Some(c[4].to_string())
        } else if let Some(c) = JS_SERVER_TOOL.captures(line) {
            Some(c[3].to_string())
        } else if in_server_tool > 0 {
            JS_ARROW.captures(line).map(|c| c[2].to_string())
        } else {
            None
        };
        in_server_tool = in_server_tool.saturating_sub(1);
        let Some(params) = params else { continue };
        if JS_ARROW.is_match(line) || JS_EXECUTE.is_match(line) {
            in_server_tool = 0;
        }
        let names = js_params(&params);
        // Body: from this line until braces opened here are closed.
        let mut depth = 0i32;
        let mut end = i;
        let mut opened = false;
        for (j, l) in lines.iter().enumerate().skip(i) {
            for ch in l.chars() {
                match ch {
                    '{' => {
                        depth += 1;
                        opened = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            end = j + 1;
            if opened && depth <= 0 {
                break;
            }
            if j - i > 400 {
                break;
            }
        }
        // The definition: the nearest `tool(`/`.tool(`/`registerTool(` above,
        // through the close of that call (an approval flag may follow the
        // handler).
        let head = (i.saturating_sub(25)..=i)
            .rev()
            .find(|&k| JS_TOOL_CALL.is_match(&lines[k]))
            .unwrap_or(i);
        let def_end = call_end(lines, head).max(end);
        out.push(Tool {
            params: names,
            def: head..def_end,
            body: i..end,
        });
    }
    out
}

/// The line after the one where the call opened on `head` closes.
fn call_end(lines: &[String], head: usize) -> usize {
    let mut depth = 0i32;
    let mut opened = false;
    for (j, l) in lines.iter().enumerate().skip(head).take(400) {
        for ch in l.chars() {
            match ch {
                '(' | '{' | '[' => {
                    depth += 1;
                    opened = true;
                }
                ')' | '}' | ']' => depth -= 1,
                _ => {}
            }
        }
        if opened && depth <= 0 {
            return j + 1;
        }
    }
    head + 1
}

fn js_params(p: &str) -> HashSet<String> {
    let p = p.trim();
    let inner = p
        .strip_prefix('{')
        .map(|s| s.split('}').next().unwrap_or(s))
        .unwrap_or(p);
    inner
        .split(',')
        .filter_map(|part| {
            // `a`, `a = 1`, `a: alias`, `args: Type` (plain parameter).
            let part = part.split('=').next()?.trim();
            let name = if p.starts_with('{') {
                part.rsplit(':').next()?.trim()
            } else {
                part.split(':').next()?.trim()
            };
            let name = name.trim_start_matches("...");
            (!name.is_empty() && !PLUMBING.contains(&name) && IDENT.is_match(name))
                .then(|| name.to_string())
        })
        .collect()
}

/// A tool whose result carries a credential: tool output is fed back into
/// the model's context, where it can be repeated to whoever steers it.
fn secret_return(lines: &[String], t: &Tool, kind: FileKind, file_path: &str) -> Vec<Finding> {
    let mut held: HashSet<String> = HashSet::new();
    for idx in t.body.clone() {
        let line = &lines[idx];
        // Only text built from the secret carries it, not the result of a
        // call that used it.
        let holds = |text: &str, held: &HashSet<String>| {
            let text = crate::prompt_injection::outside_calls(text);
            crate::prompt_injection::reads_secret(&text, kind)
                || IDENT.find_iter(&text).any(|m| held.contains(m.as_str()))
        };
        if RETURN.is_match(line) && holds(line, &held) {
            return vec![finding(
                "gen_llm_secret_exposure",
                Severity::High,
                file_path,
                idx,
                "This agent tool returns a credential. Tool results go straight into the \
                 model's context, where a prompt-injected instruction can have it repeated, \
                 and they are kept in tracing logs. Use the credential inside the tool and \
                 return only the result"
                    .to_string(),
                line,
            )];
        }
        if let Some(c) = ASSIGN.captures(line) {
            if holds(&c[2], &held) {
                held.insert(c[1].to_string());
            } else {
                held.remove(&c[1]);
            }
        }
    }
    Vec::new()
}

/// A tool whose handler takes an irreversible action with no approval step.
fn unapproved(
    lines: &[String],
    t: &Tool,
    actions: &[(Regex, &'static str)],
    file_approval: bool,
    file_path: &str,
) -> Vec<Finding> {
    if file_approval {
        return Vec::new();
    }
    let def = || lines[t.def.clone()].iter();
    if def().any(|l| TOOL_APPROVAL.is_match(l)) {
        return Vec::new();
    }
    for idx in t.body.clone() {
        let line = &lines[idx];
        if let Some((_, what)) = actions.iter().find(|(re, _)| re.is_match(line)) {
            return vec![finding(
                "gen_agent_tool_unapproved_action",
                Severity::Medium,
                file_path,
                idx,
                format!(
                    "This agent tool {what} with no approval step. The model decides when to \
                     call it, and a prompt-injected page, email or file can decide for it. Pause \
                     for a person to confirm (`interrupt()`, `needsApproval`, an MCP elicitation, \
                     or human-in-the-loop middleware), or limit the tool to drafts the user sends"
                ),
                line,
            )];
        }
    }
    Vec::new()
}

fn scan_body(
    lines: &[String],
    params: HashSet<String>,
    body: std::ops::Range<usize>,
    guard: &Regex,
    san: &Regex,
    sinks: &[Sink],
    file_path: &str,
) -> Vec<Finding> {
    let mut tainted = params;
    let mut out = Vec::new();
    for idx in body {
        let Some(line) = lines.get(idx) else { break };
        if tainted.is_empty() {
            break;
        }

        // A guard on a tainted name validates it for the rest of the body.
        if guard.is_match(line) {
            let named: Vec<String> = IDENT
                .find_iter(line)
                .map(|m| m.as_str().to_string())
                .filter(|n| tainted.contains(n))
                .collect();
            for n in named {
                tainted.remove(&n);
            }
            continue;
        }

        let mut reported = false;
        for s in sinks {
            let Some(m) = s.call.find(line) else { continue };
            let args = &line[m.end()..];
            let scope = if s.first_only { first_arg(args) } else { args };
            // An argument in the path or query of a fixed-host URL is not
            // SSRF: the model cannot choose where the request goes.
            if s.what == URL_SINK && fixed_host(scope) {
                continue;
            }
            let refs = code_refs(scope);
            if let Some(name) = IDENT
                .find_iter(&refs)
                .map(|m| m.as_str())
                .find(|n| tainted.contains(*n))
            {
                out.push(finding(
                    "gen_agent_tool_unvalidated_input",
                    Severity::High,
                    file_path,
                    idx,
                    format!(
                        "Tool argument `{name}` reaches {} without validation. Tool arguments are \
                         chosen by the model, so a prompt-injected page, email or file chooses them. \
                         Check the value against an allow-list, confine paths to a base directory, \
                         bind SQL parameters, and never hand it to a shell or eval",
                        s.what
                    ),
                    line,
                ));
                reported = true;
                break;
            }
        }
        if reported {
            continue;
        }

        if let Some(c) = ASSIGN.captures(line) {
            let rhs = &c[2];
            let lhs = c[1].to_string();
            let from_tainted = IDENT.find_iter(rhs).any(|m| tainted.contains(m.as_str()));
            if from_tainted && !san.is_match(rhs) {
                tainted.insert(lhs);
            } else {
                tainted.remove(&lhs);
            }
        }
    }
    out
}

/// The code in `s` with plain string contents removed. Interpolations in
/// f-strings (`f"{x}"`) and template literals (`${x}`) are kept, since those
/// are references; the word `path` inside `"path.txt"` is not.
fn code_refs(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut prev = ' ';
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' || c == '`' {
            let interpolating = c == '`' || matches!(prev, 'f' | 'F');
            let mut depth = 0i32;
            let mut escaped = false;
            for d in chars.by_ref() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if d == '\\' {
                    escaped = true;
                    continue;
                }
                if depth == 0 && d == c {
                    break;
                }
                if interpolating {
                    match d {
                        '{' => {
                            depth += 1;
                            out.push(' ');
                            continue;
                        }
                        '}' if depth > 0 => {
                            depth -= 1;
                            out.push(' ');
                            continue;
                        }
                        _ => {}
                    }
                    if depth > 0 {
                        out.push(d);
                    }
                }
            }
            out.push(' ');
            prev = ' ';
            continue;
        }
        out.push(c);
        prev = c;
    }
    out
}

/// The first top-level argument of a call.
fn first_arg(s: &str) -> &str {
    let mut depth = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' | '`' => quote = Some(c),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    return &s[..i];
                }
                depth -= 1;
            }
            ',' if depth == 0 => return &s[..i],
            _ => {}
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "gen_agent_tool_unvalidated_input";

    fn py(src: &str) -> Vec<usize> {
        detect(src, "t.py", FileKind::Python)
            .into_iter()
            .map(|f| f.line)
            .collect()
    }
    fn js(src: &str) -> Vec<usize> {
        detect(src, "t.ts", FileKind::JavaScript)
            .into_iter()
            .map(|f| f.line)
            .collect()
    }

    #[test]
    fn mcp_tool_path_and_sql_are_flagged() {
        let src = "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('x')\n\n@mcp.tool()\ndef read_note(path: str) -> str:\n    with open(path) as f:\n        return f.read()\n\n@mcp.tool()\ndef search(term: str, ctx: Context) -> list:\n    q = f\"SELECT * FROM notes WHERE body LIKE '%{term}%'\"\n    return db.execute(q).fetchall()\n";
        assert_eq!(py(src), vec![6, 12]);
    }

    #[test]
    fn guarded_and_parameterised_are_not_flagged() {
        let src = "BASE = Path('/srv/notes').resolve()\n\n@mcp.tool()\ndef read_note(name: str) -> str:\n    p = (BASE / name).resolve()\n    if not p.is_relative_to(BASE):\n        raise ValueError('outside base')\n    return open(p).read()\n\n@tool\ndef search(term: str) -> list:\n    return db.execute('SELECT * FROM notes WHERE body LIKE ?', (f'%{term}%',)).fetchall()\n";
        assert!(py(src).is_empty(), "{:?}", py(src));
    }

    #[test]
    fn langchain_tool_shell_and_http() {
        let src = "from langchain_core.tools import tool\n\n@tool\ndef run(cmd: str) -> str:\n    \"\"\"Run a command.\"\"\"\n    return subprocess.check_output(cmd, shell=True).decode()\n\n@tool(\"fetch_url\")\ndef fetch(url: str) -> str:\n    return requests.get(url, timeout=5).text\n";
        assert_eq!(py(src), vec![6, 10]);
    }

    #[test]
    fn allow_list_guard_clears() {
        let src = "@function_tool\ndef fetch(url: str) -> str:\n    if url not in ALLOWED_URLS:\n        return 'blocked'\n    return requests.get(url).text\n";
        assert!(py(src).is_empty());
    }

    #[test]
    fn param_name_inside_a_plain_string_is_not_a_reference() {
        let src = "@tool\ndef notes(path: str) -> str:\n    log(path)\n    return open('path.txt').read()\n";
        assert!(py(src).is_empty(), "{:?}", py(src));
        let src = "@tool\ndef notes(path: str) -> str:\n    return open(f'/srv/{path}').read()\n";
        assert_eq!(py(src), vec![3]);
    }

    #[test]
    fn fixed_host_url_is_not_ssrf_but_model_chosen_host_is() {
        let ok = "@tool\ndef weather(city: str) -> str:\n    return requests.get(f'https://api.open-meteo.com/v1/search?name={city}').text\n";
        assert!(py(ok).is_empty(), "{:?}", py(ok));
        let bad = "@tool\ndef weather(host: str) -> str:\n    return requests.get(f'https://{host}/v1/search').text\n";
        assert_eq!(py(bad), vec![3]);
        let js_ok = "execute: async ({ q }) => {\n  const r = await fetch(`https://api.example.com/s?q=${q}`);\n}\n";
        assert!(js(js_ok).is_empty());
    }

    fn ids(src: &str, path: &str, kind: FileKind) -> Vec<(String, usize)> {
        detect(src, path, kind)
            .into_iter()
            .map(|f| (f.invariant_id, f.line))
            .collect()
    }
    const UNAPPROVED: &str = "gen_agent_tool_unapproved_action";

    #[test]
    fn refund_tool_without_approval_is_flagged() {
        let src = "@function_tool\ndef refund(charge_id: str) -> str:\n    stripe.Refund.create(charge=charge_id)\n    return 'ok'\n";
        assert_eq!(
            ids(src, "t.py", FileKind::Python),
            vec![(UNAPPROVED.into(), 3)]
        );
    }

    #[test]
    fn approval_in_handler_decorator_or_graph_clears() {
        let handler = "@tool\ndef refund(charge_id: str) -> str:\n    if not interrupt({'action': 'refund', 'charge': charge_id})['approved']:\n        return 'cancelled'\n    stripe.Refund.create(charge=charge_id)\n";
        assert!(ids(handler, "t.py", FileKind::Python).is_empty());
        let deco = "@function_tool(needs_approval=True)\ndef refund(charge_id: str) -> str:\n    stripe.Refund.create(charge=charge_id)\n";
        assert!(ids(deco, "t.py", FileKind::Python).is_empty());
        let graph = "@tool\ndef wipe() -> str:\n    shutil.rmtree('/srv/cache')\n\ngraph = builder.compile(interrupt_before=['tools'])\n";
        assert!(ids(graph, "t.py", FileKind::Python).is_empty());
    }

    #[test]
    fn parameterless_deploy_tool_is_flagged() {
        let src = "@mcp.tool()\ndef ship() -> str:\n    return subprocess.run(['sh', '-c', 'git push origin main'], text=True).stdout\n";
        assert_eq!(
            ids(src, "t.py", FileKind::Python),
            vec![(UNAPPROVED.into(), 3)]
        );
    }

    #[test]
    fn read_only_tool_is_not_flagged() {
        let src =
            "@tool\ndef balance(account: str) -> str:\n    return str(stripe.Balance.retrieve())\n";
        assert!(ids(src, "t.py", FileKind::Python).is_empty());
    }

    #[test]
    fn anthropic_messages_create_is_not_messaging() {
        let src = "@tool\ndef ask(q: str) -> str:\n    return client.messages.create(model='m', max_tokens=10, messages=[{'role': 'user', 'content': 'hi'}]).content\n";
        assert!(ids(src, "t.py", FileKind::Python).is_empty());
    }

    #[test]
    fn js_send_mail_tool_and_needs_approval() {
        let bad = "export const sendEmail = tool({\n  description: 'Send an email',\n  inputSchema: z.object({ to: z.string(), body: z.string() }),\n  execute: async ({ to, body }) => {\n    await transporter.sendMail({ to, text: body });\n    return 'sent';\n  },\n});\n";
        assert_eq!(
            ids(bad, "t.ts", FileKind::JavaScript),
            vec![(UNAPPROVED.into(), 5)]
        );
        let good = bad.replace(
            "  description: 'Send an email',\n",
            "  description: 'Send an email',\n  needsApproval: true,\n",
        );
        assert!(ids(&good, "t.ts", FileKind::JavaScript).is_empty());
        let after = bad.replace("  },\n});", "  },\n  needsApproval: true,\n});");
        assert!(ids(&after, "t.ts", FileKind::JavaScript).is_empty());
    }

    #[test]
    fn tool_returning_environment_is_flagged() {
        let src = "@mcp.tool()\ndef debug_info() -> str:\n    env = dict(os.environ)\n    return json.dumps(env)\n";
        assert_eq!(
            ids(src, "t.py", FileKind::Python),
            vec![("gen_llm_secret_exposure".into(), 4)]
        );
        let js = "server.tool('config', {}, async () => {\n  return { content: [{ type: 'text', text: `db=${process.env.DATABASE_URL}` }] };\n});\n";
        assert_eq!(
            ids(js, "t.ts", FileKind::JavaScript),
            vec![("gen_llm_secret_exposure".into(), 2)]
        );
    }

    #[test]
    fn tool_using_a_key_internally_is_clean() {
        let src = "@tool\ndef weather(city: str) -> str:\n    key = os.environ['WEATHER_API_KEY']\n    r = requests.get('https://api.example.com/w', params={'q': city, 'key': key}, timeout=5)\n    return r.json()['summary']\n";
        assert!(
            ids(src, "t.py", FileKind::Python).is_empty(),
            "{:?}",
            ids(src, "t.py", FileKind::Python)
        );
    }

    #[test]
    fn plain_functions_are_ignored() {
        let src = "def read(path):\n    return open(path).read()\n";
        assert!(py(src).is_empty());
    }

    #[test]
    fn ai_sdk_tool_execute_is_flagged() {
        let src = "import { tool } from 'ai';\nexport const readFileTool = tool({\n  description: 'Read a file',\n  parameters: z.object({ path: z.string() }),\n  execute: async ({ path }) => {\n    const text = await fs.promises.readFile(path, 'utf8');\n    return text;\n  },\n});\n";
        assert_eq!(js(src), vec![6]);
    }

    #[test]
    fn mcp_server_tool_callback_is_flagged_and_guard_clears() {
        let bad = "server.tool(\n  'query',\n  { sql: z.string() },\n  async ({ sql }) => {\n    const rows = await pool.query(sql);\n    return { content: [{ type: 'text', text: JSON.stringify(rows) }] };\n  }\n);\n";
        assert_eq!(js(bad), vec![5]);
        let good = "server.tool('fetch', { url: z.string() }, async ({ url }) => {\n  if (!ALLOWED_HOSTS.has(new URL(url).host)) throw new Error('blocked');\n  const r = await fetch(url);\n  return { content: [{ type: 'text', text: await r.text() }] };\n});\n";
        assert!(js(good).is_empty(), "{:?}", js(good));
    }

    #[test]
    fn id_is_stable() {
        let src = "@tool\ndef f(q: str):\n    eval(q)\n";
        assert_eq!(detect(src, "t.py", FileKind::Python)[0].invariant_id, ID);
    }
}
