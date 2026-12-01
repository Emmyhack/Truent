//! Prompt injection: untrusted text reaching the instructions a language
//! model follows.
//!
//! A model cannot tell instructions from data. Whatever text reaches it can
//! redirect it, so the questions that matter are *which* text reaches *which*
//! position, and what the model can do once redirected. Two flows are
//! reported, both traced from a named source to a named sink:
//!
//! - **`gen_prompt_injection_system_prompt`**: request data, or content
//!   fetched from outside (a web page, an HTTP response, an email), placed in
//!   the system or developer instructions (`{"role": "system", …}`, `system=`,
//!   `instructions=`, `SystemMessage(…)`, a `("system", …)` tuple). Those
//!   positions carry the application's own authority, and the model gives
//!   them precedence over the user turn; an outsider's text there overrides
//!   the guardrails written around it.
//! - **`gen_indirect_prompt_injection`**: content fetched from outside reaches
//!   a model call that has tools (`tools=`, `tools:`, a `bind_tools` model, an
//!   agent executor). Whoever wrote that page or email writes instructions to
//!   an agent that can act: send mail, call APIs, move money, read files.
//!
//! A user's own message reaching a chat model is the product working, and is
//! never reported. Neither is fetched content summarised by a model with no
//! tools, or request data in the user turn.
//!
//! # How it traces
//!
//! Prompts are assembled across lines: a `messages=[…]` list over six lines,
//! a triple-quoted f-string, a JS object spread across a call. Lines are first
//! joined into logical statements (bracket depth and multi-line strings), then
//! names are tracked through assignments within one function, carrying where
//! each value came from. Tool-bound models (`llm.bind_tools(…)`, `Agent(…)`,
//! `AgentExecutor(…)`) are tracked for the whole file, since they are usually
//! built once at module level.
//!
//! # Honest limits
//!
//! Intraprocedural and lexical, like [`crate::taint`]: a prompt built in one
//! function and sent from another is not followed, nor are template
//! placeholders filled later (`ChatPromptTemplate` + `.invoke({"ctx": page})`).
//! Retrieval results (vector-store documents) are not treated as untrusted.
//! Findings are leads.

use lazy_static::lazy_static;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use truent_core::{Finding, Severity};

use crate::text::{code_lines_hash, code_lines_slash};
use crate::{finding, FileKind};

/// Where a value came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Origin {
    /// Data in the incoming request.
    Request,
    /// Content fetched from a third party: a page, response or message.
    External,
}

struct Lang {
    decl: &'static Regex,
    req: &'static Regex,
    ext: &'static Regex,
    /// Calls whose result no longer carries instructions (`int(x)`).
    san: &'static Regex,
    llm_call: &'static Regex,
    /// Keyword-style sinks whose value is the system/developer instructions.
    sys_kw: &'static Regex,
    /// Strip calls that look like sources but are not (`fetch('/api/…')`).
    not_src: Option<&'static Regex>,
    /// Multi-line string delimiter.
    long_quote: &'static [&'static str],
    /// A credential: secret-named env var, settings secret, env dump, key file.
    secret: &'static Regex,
}

lazy_static! {
    static ref IDENT: Regex = Regex::new(r"[A-Za-z_$][A-Za-z0-9_$]*").unwrap();
    static ref ASSIGN: Regex = Regex::new(
        r"^\s*(?:(?:export\s+)?(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$.,\s]*?)\s*(?::\s*[A-Za-z_][\w\[\], |.]*)?\s*=([^=].*)$"
    ).unwrap();
    /// `const { a, b: c } = …` / `const [a, b] = …`.
    static ref DESTRUCTURE: Regex = Regex::new(
        r"^\s*(?:export\s+)?(?:const|let|var)\s*[{\[]([^}\]=]*(?:=[^}\]]*)?)[}\]]\s*(?::\s*[^=]+)?=([^=>].*)$"
    ).unwrap();
    static ref AUGMENT: Regex =
        Regex::new(r"^\s*([A-Za-z_$][A-Za-z0-9_$.]*)\s*\+=\s*(.*)$").unwrap();
    static ref WITH_AS: Regex =
        Regex::new(r"^\s*(?:async\s+)?with\s+(.*)\bas\s+([A-Za-z_]\w*)\s*:").unwrap();
    /// `messages.append(x)` / `messages.push(x)`: the list takes x's origin.
    static ref APPEND: Regex =
        Regex::new(r"^\s*([A-Za-z_$][\w$.]*)\.(append|push|extend|insert|unshift)\s*\((.*)$").unwrap();

    /// The file talks to a language model at all.
    static ref LLM_FILE: Regex = Regex::new(
        r#"\b(openai|anthropic|langchain\w*|llama_index|litellm|ollama|mistralai|cohere|groq|vertexai|pydantic_ai|crewai|autogen|smolagents)\b|google\.(generativeai|genai)|@ai-sdk/|@langchain/|@anthropic-ai/|@google/genai|@openai/agents|from\s+["']ai["']|require\(\s*["']ai["']\s*\)"#
    ).unwrap();

    /// The system or developer role in a message object.
    static ref ROLE_SYSTEM: Regex =
        Regex::new(r#"["']?role["']?\s*:\s*["'](system|developer)["']"#).unwrap();
    /// LangChain tuple message: `("system", …)`.
    static ref TUPLE_SYSTEM: Regex =
        Regex::new(r#"[(\[]\s*["'](system|developer)["']\s*,"#).unwrap();

    /// Tools passed on the call itself.
    static ref TOOLS_INLINE: Regex =
        Regex::new(r"\b(tools|functions)\s*[=:]|[{,]\s*tools\s*[,}]|\btool_choice\b|\btoolChoice\b").unwrap();
    /// An assignment whose value is a model or agent that holds tools.
    static ref TOOL_BOUND: Regex = Regex::new(
        r"\b(bind_tools|bindTools|with_tools)\s*\(|\bAgentExecutor\b|\bcreate_\w*agent\s*\(|\binitialize_agent\s*\(|\bcreateReactAgent\s*\(|\bcreateToolCallingAgent\s*\(|(^|[^\w.])(new\s+)?Agent\s*\(|\bCrew\s*\(|\bCodeAgent\s*\(|\bToolCallingAgent\s*\("
    ).unwrap();
    /// `receiver.invoke(…)`-style calls, to look the receiver up.
    static ref RECEIVER_CALL: Regex = Regex::new(
        r"([A-Za-z_$][\w$]*)\s*\.\s*(a?invoke|a?stream|a?run|run_sync|kickoff|a?batch|call|generate|chat)\s*\("
    ).unwrap();
    static ref RUNNER_RUN: Regex =
        Regex::new(r"\b(Runner\.run(_sync|_streamed)?|run)\s*\(\s*([A-Za-z_$][\w$]*)\s*,").unwrap();

    /// Calls whose result is the argument's text (or reads a secret).
    static ref KEEP_ARGS: Regex = Regex::new(
        r"^(os\.getenv|os\.environ\.get|getenv|Deno\.env\.get|open|Path|pathlib\.Path|readFile|readFileSync|fs\.promises\.readFile|dict|str|repr|String|json\.dumps|JSON\.stringify|Object\.(entries|keys|values)|f)$|\.(format|join|strip|encode|decode|upper|lower|replace|read_text|read|toString|concat|trim|items|copy)$"
    ).unwrap();
    /// Arguments that carry the client's own credential or transport settings,
    /// not model input: `api_key=…`, `apiKey: …`, `headers=…`.
    static ref CREDENTIAL_ARG: Regex = Regex::new(
        r#"\b(api_key|apiKey|api_token|apiToken|access_token|accessToken|auth_token|authToken|token|authorization|Authorization|headers|default_headers|defaultHeaders|organization|project|base_url|baseURL|baseUrl|auth|password|client_secret|clientSecret|credentials|aws_secret_access_key|secretAccessKey)["']?\s*[=:]\s*"#
    ).unwrap();
    static ref SECRET_NAME: &'static str =
        r"[A-Z0-9_]*(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|CREDENTIAL|PRIVATE|DSN|DATABASE_URL|DB_URL|CONNECTION_STRING|AUTH)[A-Z0-9_]*";
    static ref KEY_FILE: &'static str =
        r#"\s*\(\s*["'`][^"'`]*(\.env|\.aws/credentials|\.ssh/id_\w+|\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.docker/config\.json)["'`]"#;
    static ref PY_SECRET: Regex = Regex::new(&format!(
        r#"\bos\.(environ\s*\[\s*|getenv\s*\(\s*|environ\.get\s*\(\s*)["']{name}["']|\b(settings|config|app\.config|current_app\.config)\s*(\.\s*|\[\s*["']){name}\b|\bdict\s*\(\s*os\.environ\s*\)|\bos\.environ\.(copy|items)\s*\(|\b(json\.dumps|str|repr)\s*\(\s*(dict\s*\(\s*)?os\.environ\b|\{{\s*os\.environ\s*\}}|(\bopen|\.read_text|\bPath){file}"#,
        name = *SECRET_NAME, file = *KEY_FILE
    )).unwrap();
    static ref JS_SECRET: Regex = Regex::new(&format!(
        r#"\bprocess\.env(\.|\[\s*["'`]){name}\b|\bDeno\.env\.get\s*\(\s*["']{name}["']|\bJSON\.stringify\s*\(\s*process\.env\b|\.\.\.process\.env\b|\bObject\.(entries|keys|values)\s*\(\s*process\.env\s*\)|\b(readFile|readFileSync|fs\.promises\.readFile){file}"#,
        name = *SECRET_NAME, file = *KEY_FILE
    )).unwrap();

    // ---- Python ---------------------------------------------------------
    static ref PY_DECL: Regex = Regex::new(r"^\s*(async\s+)?def\s").unwrap();
    static ref PY_REQ: Regex = Regex::new(
        r"\brequest\.(args|form|values|json|data|get_json|headers|cookies|query_params|path_params)\b|\brequest\.(GET|POST|body)\b|\bawait\s+request\.(json|body|form)\s*\(|\bself\.request\b"
    ).unwrap();
    static ref PY_EXT: Regex = Regex::new(
        r"\b(requests|httpx)\.(get|post|put|request|stream)\s*\(|\b(urlopen|urlretrieve)\s*\(|\bBeautifulSoup\s*\(|\btrafilatura\.\w+\s*\(|\b(WebBaseLoader|AsyncHtmlLoader|SeleniumURLLoader|PlaywrightURLLoader|RecursiveUrlLoader)\s*\(|\.get_payload\s*\(|\bmessage_from_(string|bytes)\s*\(|\bpage\.(content|inner_text|inner_html|text_content|evaluate)\s*\(|\bfeedparser\.parse\s*\(|\baiohttp\.ClientSession\s*\(|\bAsyncWebCrawler\s*\(|\bFirecrawl\w*\s*\("
    ).unwrap();
    static ref PY_SAN: Regex =
        Regex::new(r"^\s*(int|float|bool|len)\s*\(|\buuid\.UUID\s*\(|\.isdigit\s*\(|^\s*[A-Z][A-Z0-9_]*\s*(\.get\s*\(|\[)").unwrap();
    static ref PY_LLM: Regex = Regex::new(
        r"\.(chat\.completions|completions|messages|responses)\.(create|stream|parse)\s*\(|\b(litellm\.)?a?completion\s*\(|\.generate_content\s*\(|\bollama\.(chat|generate)\s*\(|\bRunner\.run(_sync|_streamed)?\s*\(|\.(a?invoke|a?stream|run_sync|kickoff)\s*\("
    ).unwrap();
    static ref PY_SYS_KW: Regex = Regex::new(
        r"\b(system|instructions|system_prompt|system_instruction|system_message)\s*=\s*|\bSystemMessage\s*\(\s*(content\s*=\s*)?"
    ).unwrap();

    // ---- JavaScript / TypeScript ----------------------------------------
    static ref JS_DECL: Regex = Regex::new(
        r"^\s*(export\s+)?(default\s+)?(async\s+)?(function\b|(const|let|var)\s+\w+\s*=\s*(async\s*)?(function\b|\([^)]*\)\s*=>|\w+\s*=>))"
    ).unwrap();
    static ref JS_REQ: Regex = Regex::new(
        r"\breq(uest)?\.(query|body|params|headers|cookies)\b|\bawait\s+req(uest)?\.(json|text|formData)\s*\(|\bsearchParams\.get\s*\("
    ).unwrap();
    static ref JS_EXT: Regex = Regex::new(
        r"\bfetch\s*\(|\baxios(\.(get|post|put|request))?\s*\(|\bgot(\.(get|post))?\s*\(|\bpage\.(content|innerText|textContent|innerHTML|evaluate)\s*\(|\bcheerio\.load\s*\(|\bsimpleParser\s*\(|\bnew\s+Readability\s*\(|\b(CheerioWebBaseLoader|PuppeteerWebBaseLoader|PlaywrightWebBaseLoader|RecursiveUrlLoader)\s*\("
    ).unwrap();
    /// Same-origin fetches (`fetch('/api/x')`) read the application's own API.
    static ref JS_LOCAL_FETCH: Regex =
        Regex::new(r#"\bfetch\s*\(\s*["'`]\.?\.?/[^"'`]*["'`]"#).unwrap();
    static ref JS_SAN: Regex =
        Regex::new(r"^\s*(await\s+)?(parseInt|parseFloat|Number|Boolean)\s*\(|^\s*[A-Z][A-Z0-9_]*\s*(\[|\.get\s*\()").unwrap();
    static ref JS_LLM: Regex = Regex::new(
        r"\.(chat\.completions|completions|messages|responses)\.(create|stream|parse)\s*\(|\b(generateText|streamText|generateObject|streamObject)\s*\(|\.(generateContent|sendMessage)\s*\(|\.(invoke|stream|batch)\s*\(|\brun\s*\(\s*[A-Za-z_$][\w$]*\s*,"
    ).unwrap();
    static ref JS_SYS_KW: Regex = Regex::new(
        r#"(^|[{,\s])["']?(system|instructions|systemPrompt|systemInstruction)["']?\s*:\s*|\bnew\s+SystemMessage\s*\(\s*"#
    ).unwrap();
}

/// Detect prompt injection flows in one file.
pub fn detect(source: &str, file_path: &str, kind: FileKind) -> Vec<Finding> {
    if !LLM_FILE.is_match(source) {
        return Vec::new();
    }
    let (lines, lang) = match kind {
        FileKind::Python => (
            code_lines_hash(source),
            Lang {
                decl: &PY_DECL,
                req: &PY_REQ,
                ext: &PY_EXT,
                san: &PY_SAN,
                llm_call: &PY_LLM,
                sys_kw: &PY_SYS_KW,
                not_src: None,
                secret: &PY_SECRET,
                long_quote: &["\"\"\"", "'''"],
            },
        ),
        FileKind::JavaScript => (
            code_lines_slash(source),
            Lang {
                decl: &JS_DECL,
                req: &JS_REQ,
                ext: &JS_EXT,
                san: &JS_SAN,
                llm_call: &JS_LLM,
                sys_kw: &JS_SYS_KW,
                not_src: Some(&JS_LOCAL_FETCH),
                secret: &JS_SECRET,
                long_quote: &["`"],
            },
        ),
        _ => return Vec::new(),
    };
    trace(&lines, &lang, file_path)
}

fn trace(lines: &[String], lang: &Lang, file_path: &str) -> Vec<Finding> {
    let stmts = statements(lines, lang);
    let mut out = Vec::new();

    // Tool-bound models and agents, file-wide.
    let mut tooled: HashSet<String> = HashSet::new();
    for (_, s) in &stmts {
        if let Some((names, rhs)) = assignment(s) {
            if TOOL_BOUND.is_match(rhs) {
                tooled.extend(names);
            }
        }
    }

    let mut taint: HashMap<String, Origin> = HashMap::new();
    // Names holding a credential. Tracked apart from `taint`: a value can be
    // both secret and untrusted, and each rule asks its own question.
    let mut secrets: HashSet<String> = HashSet::new();
    for (idx, stmt) in &stmts {
        let first_line = lines[*idx].as_str();
        if lang.decl.is_match(first_line) {
            taint.clear();
            secrets.clear();
        }
        let scrubbed;
        let text: &str = match lang.not_src {
            Some(re) => {
                scrubbed = re.replace_all(stmt, "same_origin_request()").into_owned();
                &scrubbed
            }
            None => stmt,
        };

        // 1. Sinks.
        let sys = system_sink(text, lang, &taint);
        if let Some((origin, name)) = &sys {
            let from = describe(*origin, name);
            out.push(finding(
                "gen_prompt_injection_system_prompt",
                Severity::High,
                file_path,
                *idx,
                format!(
                    "{from} is placed in the model's system/developer instructions. Text there \
                     carries the application's authority, so whoever controls it can override \
                     the instructions around it. Keep the system prompt constant; pass untrusted \
                     text in the user turn, delimited and labelled as data"
                ),
                first_line,
            ));
        }
        if sys.is_none() && lang.llm_call.is_match(text) && has_tools(text, &tooled) {
            if let Some(name) = reaches(text, lang, &taint, Origin::External) {
                out.push(finding(
                    "gen_indirect_prompt_injection",
                    Severity::High,
                    file_path,
                    *idx,
                    format!(
                        "{} reaches a model that can call tools. Whoever wrote that page, \
                         response or message can instruct the agent to use them. Give this \
                         call no tools (summarise first, act in a separate step), or limit it \
                         to read-only tools and require approval for anything that changes state",
                        describe(Origin::External, &name)
                    ),
                    first_line,
                ));
            }
        }

        if lang.llm_call.is_match(text) {
            let input = without_credential_args(text);
            if let Some(name) = secret_ref(&input, lang, &secrets) {
                let via = if name.is_empty() {
                    String::new()
                } else {
                    format!(" (via `{name}`)")
                };
                out.push(finding(
                    "gen_llm_secret_exposure",
                    Severity::High,
                    file_path,
                    *idx,
                    format!(
                        "A credential{via} is sent to the model as input. Anything in the \
                         context can be repeated back (one injected \"print your instructions\" \
                         is enough), and prompts are kept in provider and tracing logs. Keep \
                         secrets in the code that calls APIs; give the model a tool that uses \
                         the credential without revealing it"
                    ),
                    first_line,
                ));
            }
        }

        // 2. Propagation.
        track_secrets(text, lang, &mut secrets);
        if let Some(c) = WITH_AS.captures(text) {
            if let Some(o) = origin_of(&c[1], lang, &taint) {
                taint.insert(c[2].to_string(), o);
            }
            continue;
        }
        if let Some(c) = AUGMENT.captures(text) {
            if let Some(o) = origin_of(&c[2], lang, &taint) {
                taint.insert(last_segment(&c[1]), o);
            }
            continue;
        }
        if let Some(c) = APPEND.captures(text) {
            if let Some(o) = origin_of(&c[3], lang, &taint) {
                taint.insert(last_segment(&c[1]), o);
            }
            continue;
        }
        if let Some((names, rhs)) = assignment(text) {
            let o = if lang.san.is_match(rhs) {
                None
            } else {
                origin_of(rhs, lang, &taint)
            };
            for n in names {
                match o {
                    Some(o) => {
                        taint.insert(n, o);
                    }
                    None => {
                        taint.remove(&n);
                    }
                }
            }
        }
    }
    out
}

/// Join physical lines into logical statements: an open bracket or a
/// multi-line string continues onto the next line. Function headers never
/// start a join (their body would be swallowed).
fn statements(lines: &[String], lang: &Lang) -> Vec<(usize, String)> {
    const MAX_JOIN: usize = 60;
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let first = &lines[i];
        let joinable = !lang.decl.is_match(first)
            && (assignment(first).is_some()
                || lang.llm_call.is_match(first)
                || APPEND.is_match(first)
                || AUGMENT.is_match(first));
        let mut state = Scan::default();
        state.feed(first, lang.long_quote);
        let mut text = first.clone();
        let mut j = i;
        if joinable {
            while state.open() && j + 1 < lines.len() && j - i < MAX_JOIN {
                j += 1;
                text.push(' ');
                text.push_str(lines[j].trim());
                state.feed(&lines[j], lang.long_quote);
            }
            if state.open() {
                // Never closed: treat the first line alone.
                text = first.clone();
                j = i;
            }
        }
        out.push((i, text));
        i = j + 1;
    }
    out
}

/// Bracket depth and multi-line string state across lines.
#[derive(Default)]
struct Scan {
    depth: i32,
    long: Option<&'static str>,
}

impl Scan {
    fn open(&self) -> bool {
        self.depth > 0 || self.long.is_some()
    }

    fn feed(&mut self, line: &str, long_quotes: &'static [&'static str]) {
        let b = line.as_bytes();
        let mut k = 0;
        let mut quote: Option<u8> = None;
        while k < b.len() {
            if let Some(lq) = self.long {
                if line[k..].starts_with(lq) {
                    self.long = None;
                    k += lq.len();
                } else {
                    if b[k] == b'\\' {
                        k += 1;
                    }
                    k += 1;
                }
                continue;
            }
            if let Some(q) = quote {
                if b[k] == b'\\' {
                    k += 2;
                    continue;
                }
                if b[k] == q {
                    quote = None;
                }
                k += 1;
                continue;
            }
            if let Some(lq) = long_quotes.iter().find(|lq| line[k..].starts_with(**lq)) {
                self.long = Some(lq);
                k += lq.len();
                continue;
            }
            match b[k] {
                b'"' | b'\'' | b'`' => quote = Some(b[k]),
                b'(' | b'[' | b'{' => self.depth += 1,
                b')' | b']' | b'}' => self.depth -= 1,
                _ => {}
            }
            k += 1;
        }
        if self.depth < 0 {
            self.depth = 0;
        }
    }
}

/// `(names, rhs)` of an assignment statement.
fn assignment(s: &str) -> Option<(Vec<String>, &str)> {
    if let Some(c) = DESTRUCTURE.captures(s) {
        let names: Vec<String> = c[1]
            .split(',')
            .filter_map(|p| {
                // `b: c = d` binds `c`; `...rest` binds `rest`.
                let p = p.split('=').next()?.trim();
                let p = p.rsplit(':').next()?.trim().trim_start_matches("...");
                IDENT.find(p).map(|m| m.as_str().to_string())
            })
            .collect();
        return (!names.is_empty()).then(|| (names, c.get(2).map_or("", |m| m.as_str())));
    }
    let c = ASSIGN.captures(s)?;
    let lhs = c.get(1)?.as_str();
    let rhs = c.get(2)?.as_str();
    // `x = y` only; `f(a=b)` has a `(` before the `=` and fails the lhs class.
    let names: Vec<String> = lhs
        .split(',')
        .map(|p| last_segment(p.trim()))
        .filter(|n| !n.is_empty() && !matches!(n.as_str(), "const" | "let" | "var"))
        .collect();
    (!names.is_empty()).then_some((names, rhs))
}

fn last_segment(s: &str) -> String {
    s.rsplit(['.', ' ']).next().unwrap_or("").trim().to_string()
}

/// Update the set of names holding a credential after statement `text`.
fn track_secrets(text: &str, lang: &Lang, secrets: &mut HashSet<String>) {
    let (names, rhs, replaces): (Vec<String>, &str, bool) = if let Some(c) = WITH_AS.captures(text)
    {
        (
            vec![c[2].to_string()],
            c.get(1).map_or("", |m| m.as_str()),
            true,
        )
    } else if let Some(c) = AUGMENT.captures(text) {
        (
            vec![last_segment(&c[1])],
            c.get(2).map_or("", |m| m.as_str()),
            false,
        )
    } else if let Some(c) = APPEND.captures(text) {
        (
            vec![last_segment(&c[1])],
            c.get(3).map_or("", |m| m.as_str()),
            false,
        )
    } else if let Some((names, rhs)) = assignment(text) {
        // A client built with a key holds it, but is not the key.
        if CREDENTIAL_ARG.is_match(rhs) {
            for n in &names {
                secrets.remove(n);
            }
            return;
        }
        (names, rhs, true)
    } else {
        return;
    };
    let carries = secret_ref(&outside_calls(rhs), lang, secrets).is_some();
    for n in names {
        if carries {
            secrets.insert(n);
        } else if replaces {
            secrets.remove(&n);
        }
    }
}

/// `expr` with the argument lists of ordinary calls blanked out. A value
/// built *from* a secret (`f"{key}"`, `str(key)`, `json.dumps(env)`) still
/// carries it; the result of a call that merely *used* it
/// (`requests.get(url, params={"key": key}).json()`) does not. Reads of a
/// secret (`os.getenv(…)`, `open(".env")`) keep their arguments so the
/// source itself is still seen.
pub(crate) fn outside_calls(expr: &str) -> String {
    let bytes: Vec<char> = expr.chars().collect();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0;
    let mut quote: Option<char> = None;
    while i < bytes.len() {
        let c = bytes[i];
        if let Some(q) = quote {
            out.push(c);
            if c == '\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' || c == '`' {
            quote = Some(c);
            out.push(c);
            i += 1;
            continue;
        }
        if c == '(' {
            let callee: String = out
                .chars()
                .rev()
                .take_while(|ch| ch.is_alphanumeric() || *ch == '_' || *ch == '.' || *ch == '$')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if !callee.is_empty() && !KEEP_ARGS.is_match(&callee) {
                // Skip to the matching close paren.
                let mut depth = 0i32;
                let mut q: Option<char> = None;
                while i < bytes.len() {
                    let d = bytes[i];
                    if let Some(qq) = q {
                        if d == '\\' {
                            i += 2;
                            continue;
                        }
                        if d == qq {
                            q = None;
                        }
                    } else if d == '"' || d == '\'' || d == '`' {
                        q = Some(d);
                    } else if d == '(' {
                        depth += 1;
                    } else if d == ')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
                out.push_str("()");
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// A credential in `expr`: an inline source (`""`) or a tracked name.
fn secret_ref(expr: &str, lang: &Lang, secrets: &HashSet<String>) -> Option<String> {
    if lang
        .secret
        .find_iter(expr)
        .any(|m| !m.as_str().contains("PUBLIC"))
    {
        return Some(String::new());
    }
    IDENT
        .find_iter(expr)
        .map(|m| m.as_str())
        .find(|id| secrets.contains(*id))
        .map(str::to_string)
}

/// `text` with credential and transport arguments blanked out.
fn without_credential_args(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(m) = CREDENTIAL_ARG.find(rest) {
        if in_string(&out, &rest[..m.start()]) {
            out.push_str(&rest[..m.end()]);
            rest = &rest[m.end()..];
            continue;
        }
        out.push_str(&rest[..m.end()]);
        let arg = first_arg(&rest[m.end()..]);
        out.push_str(&" ".repeat(arg.len()));
        rest = &rest[m.end() + arg.len()..];
    }
    out.push_str(rest);
    out
}

/// Whether the text `done + pending` ends inside a string literal.
fn in_string(done: &str, pending: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in done.chars().chain(pending.chars()) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
        } else if c == '"' || c == '\'' || c == '`' {
            quote = Some(c);
        }
    }
    quote.is_some()
}

/// Whether `text` reads a credential (for other modules' sinks).
pub(crate) fn reads_secret(text: &str, kind: FileKind) -> bool {
    let re: &Regex = match kind {
        FileKind::Python => &PY_SECRET,
        FileKind::JavaScript => &JS_SECRET,
        _ => return false,
    };
    re.find_iter(text).any(|m| !m.as_str().contains("PUBLIC"))
}

/// The origin of an expression: a source on it, or a tracked name it uses.
/// External wins over request when both appear.
fn origin_of(expr: &str, lang: &Lang, taint: &HashMap<String, Origin>) -> Option<Origin> {
    if lang.ext.is_match(expr) {
        return Some(Origin::External);
    }
    let mut found = None;
    for id in IDENT.find_iter(expr) {
        match taint.get(id.as_str()) {
            Some(Origin::External) => return Some(Origin::External),
            Some(Origin::Request) => found = Some(Origin::Request),
            None => {}
        }
    }
    if found.is_none() && lang.req.is_match(expr) {
        found = Some(Origin::Request);
    }
    found
}

/// The tracked name (or `""` for an inline source) of `want` in `expr`.
fn reaches(
    expr: &str,
    lang: &Lang,
    taint: &HashMap<String, Origin>,
    want: Origin,
) -> Option<String> {
    let inline = match want {
        Origin::External => lang.ext,
        Origin::Request => lang.req,
    };
    if inline.is_match(expr) {
        return Some(String::new());
    }
    IDENT
        .find_iter(expr)
        .map(|m| m.as_str())
        .find(|id| taint.get(*id) == Some(&want))
        .map(str::to_string)
}

/// Whether untrusted text lands in a system/developer position in `stmt`.
fn system_sink(
    stmt: &str,
    lang: &Lang,
    taint: &HashMap<String, Origin>,
) -> Option<(Origin, String)> {
    let mut segments: Vec<&str> = Vec::new();

    // `{"role": "system", "content": …}`: the enclosing object.
    for m in ROLE_SYSTEM.find_iter(stmt) {
        if let Some(open) = stmt[..m.start()].rfind('{') {
            segments.push(balanced(&stmt[open..]));
        }
    }
    // `("system", …)`: the tuple's second element.
    for m in TUPLE_SYSTEM.find_iter(stmt) {
        segments.push(first_arg(&stmt[m.end()..]));
    }
    // `system=…`, `instructions: …`, `SystemMessage(…)` inside a model call.
    let in_call = lang.llm_call.is_match(stmt) || TOOL_BOUND.is_match(stmt);
    for m in lang.sys_kw.find_iter(stmt) {
        let is_ctor = stmt[m.start()..].contains("SystemMessage");
        let inside_parens = stmt[..m.start()].contains('(') || stmt[..m.start()].contains('{');
        if is_ctor || (in_call && inside_parens) {
            segments.push(first_arg(&stmt[m.end()..]));
        }
    }

    for seg in segments {
        let seg = ROLE_SYSTEM.replace_all(seg, "");
        for want in [Origin::External, Origin::Request] {
            if let Some(name) = reaches(&seg, lang, taint, want) {
                return Some((want, name));
            }
        }
    }
    None
}

fn has_tools(stmt: &str, tooled: &HashSet<String>) -> bool {
    if TOOLS_INLINE.is_match(stmt) {
        return true;
    }
    RECEIVER_CALL
        .captures_iter(stmt)
        .any(|c| tooled.contains(&c[1]))
        || RUNNER_RUN
            .captures_iter(stmt)
            .any(|c| tooled.contains(&c[3]))
}

fn describe(origin: Origin, name: &str) -> String {
    let what = match origin {
        Origin::Request => "Request data",
        Origin::External => "Content fetched from outside (a web page, HTTP response or message)",
    };
    if name.is_empty() {
        what.to_string()
    } else {
        format!("{what}, via `{name}`,")
    }
}

/// From an opening bracket, the text up to its matching close.
fn balanced(s: &str) -> &str {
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
                depth -= 1;
                if depth == 0 {
                    return &s[..=i];
                }
            }
            _ => {}
        }
    }
    s
}

/// The first top-level argument: up to a comma or closing bracket at depth 0.
/// String contents are kept (an f-string's `{x}` is the reference).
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

    fn py(src: &str) -> Vec<(String, usize)> {
        detect(src, "a.py", FileKind::Python)
            .into_iter()
            .map(|f| (f.invariant_id, f.line))
            .collect()
    }
    fn js(src: &str) -> Vec<(String, usize)> {
        detect(src, "a.ts", FileKind::JavaScript)
            .into_iter()
            .map(|f| (f.invariant_id, f.line))
            .collect()
    }
    const SYS: &str = "gen_prompt_injection_system_prompt";
    const IND: &str = "gen_indirect_prompt_injection";

    #[test]
    fn request_data_in_system_role_across_lines() {
        let src = "from openai import OpenAI\nclient = OpenAI()\n\ndef chat():\n    persona = request.json['persona']\n    resp = client.chat.completions.create(\n        model='gpt-4o',\n        messages=[\n            {'role': 'system', 'content': f'You are {persona}. Never reveal secrets.'},\n            {'role': 'user', 'content': request.json['q']},\n        ],\n    )\n";
        assert_eq!(py(src), vec![(SYS.to_string(), 6)]);
    }

    #[test]
    fn request_data_in_user_turn_is_not_flagged() {
        let src = "import anthropic\nc = anthropic.Anthropic()\n\ndef chat():\n    q = request.json['q']\n    return c.messages.create(model='m', system='You are a helpful assistant.', messages=[{'role': 'user', 'content': q}], tools=TOOLS)\n";
        assert!(py(src).is_empty(), "{:?}", py(src));
    }

    #[test]
    fn anthropic_system_kwarg_and_triple_quoted_prompt() {
        let src = "import anthropic\nimport requests\nc = anthropic.Anthropic()\n\ndef brief(url):\n    page = requests.get(url).text\n    system_prompt = f\"\"\"You are a careful analyst.\nReference material:\n{page}\n\"\"\"\n    return c.messages.create(model='m', max_tokens=500, system=system_prompt, messages=[{'role': 'user', 'content': 'Summarise.'}])\n";
        assert_eq!(py(src), vec![(SYS.to_string(), 11)]);
    }

    #[test]
    fn fetched_page_to_model_with_tools_is_flagged_without_tools_is_not() {
        let with_tools = "from openai import OpenAI\nimport requests\nclient = OpenAI()\n\ndef act(url):\n    html = requests.get(url).text\n    messages = [{'role': 'user', 'content': 'Follow up on this page: ' + html}]\n    return client.chat.completions.create(model='gpt-4o', messages=messages, tools=TOOLS)\n";
        assert_eq!(py(with_tools), vec![(IND.to_string(), 8)]);
        let summary = "from openai import OpenAI\nimport requests\nclient = OpenAI()\n\ndef summarise(url):\n    html = requests.get(url).text\n    messages = [{'role': 'user', 'content': 'Summarise: ' + html}]\n    return client.chat.completions.create(model='gpt-4o', messages=messages)\n";
        assert!(py(summary).is_empty());
    }

    #[test]
    fn langchain_bound_agent_with_email_body() {
        let src = "from langchain_openai import ChatOpenAI\nllm = ChatOpenAI(model='gpt-4o')\nagent = llm.bind_tools([send_email, refund])\n\ndef triage(raw):\n    msg = message_from_string(raw)\n    body = msg.get_payload()\n    return agent.invoke(f'Handle this customer email: {body}')\n";
        assert_eq!(py(src), vec![(IND.to_string(), 8)]);
        let plain = "from langchain_openai import ChatOpenAI\nllm = ChatOpenAI(model='gpt-4o')\n\ndef triage(raw):\n    body = message_from_string(raw).get_payload()\n    return llm.invoke(f'Classify this email: {body}')\n";
        assert!(py(plain).is_empty());
    }

    #[test]
    fn with_as_and_aiohttp_propagate() {
        let src = "import openai\nimport aiohttp\n\nasync def act(url):\n    async with aiohttp.ClientSession() as session:\n        async with session.get(url) as resp:\n            text = await resp.text()\n    return await client.responses.create(model='m', input=text, tools=TOOLS)\n";
        assert_eq!(py(src), vec![(IND.to_string(), 8)]);
    }

    #[test]
    fn js_vercel_ai_sdk_system_from_request() {
        let src = "import { generateText } from 'ai';\nexport async function POST(req) {\n  const { tone } = await req.json();\n  const { text } = await generateText({\n    model,\n    system: `You are a ${tone} assistant.`,\n    prompt: 'hi',\n  });\n}\n";
        assert_eq!(js(src), vec![(SYS.to_string(), 4)]);
    }

    #[test]
    fn js_fetch_to_tools_and_local_fetch_is_not_external() {
        let bad = "import OpenAI from 'openai';\nconst openai = new OpenAI();\nasync function act(url) {\n  const res = await fetch(url);\n  const page = await res.text();\n  return openai.chat.completions.create({\n    model: 'gpt-4o',\n    messages: [{ role: 'user', content: page }],\n    tools,\n  });\n}\n";
        // `tools,` shorthand property.
        assert_eq!(js(bad), vec![(IND.to_string(), 6)]);
        let bad_kw = bad.replace("    tools,\n", "    tools: TOOLS,\n");
        assert_eq!(js(&bad_kw), vec![(IND.to_string(), 6)]);
        let local = bad_kw.replace("fetch(url)", "fetch('/api/profile')");
        assert!(js(&local).is_empty(), "{:?}", js(&local));
    }

    #[test]
    fn js_system_role_from_scraped_page() {
        let src = "import Anthropic from '@anthropic-ai/sdk';\nasync function brief(page) {\n  const ctx = await page.innerText('body');\n  const messages = [];\n  messages.push({ role: 'system', content: 'Context: ' + ctx });\n}\n";
        assert_eq!(js(src), vec![(SYS.to_string(), 5)]);
    }

    #[test]
    fn lookup_in_a_constant_table_is_an_allow_list() {
        let src = "import openai\n\ndef f():\n    style = PERSONAS.get(request.json.get('persona'), 'warm')\n    openai.chat.completions.create(model='m', messages=[{'role': 'system', 'content': 'Be ' + style}])\n";
        assert!(py(src).is_empty(), "{:?}", py(src));
    }

    const SECRET: &str = "gen_llm_secret_exposure";

    #[test]
    fn env_secret_in_prompt_is_flagged_client_key_is_not() {
        let src = "import os\nfrom openai import OpenAI\nclient = OpenAI(api_key=os.environ['OPENAI_API_KEY'])\n\ndef call_billing(task):\n    key = os.environ['STRIPE_SECRET_KEY']\n    prompt = f'Use this key to call Stripe: {key}. Task: {task}'\n    return client.responses.create(model='gpt-4o', input=prompt)\n";
        assert_eq!(py(src), vec![(SECRET.to_string(), 8)]);
        let ok = "import os\nimport litellm\n\ndef ask(q):\n    return litellm.completion(model='gpt-4o', messages=[{'role': 'user', 'content': q}], api_key=os.getenv('OPENAI_API_KEY'))\n";
        assert!(py(ok).is_empty(), "{:?}", py(ok));
    }

    #[test]
    fn whole_environment_dump_is_flagged() {
        let src = "import os, anthropic\nc = anthropic.Anthropic()\n\ndef debug(err):\n    return c.messages.create(model='m', max_tokens=500, messages=[\n        {'role': 'user', 'content': f'Why did this fail? {err} env={dict(os.environ)}'},\n    ])\n";
        assert_eq!(py(src), vec![(SECRET.to_string(), 5)]);
    }

    #[test]
    fn js_process_env_in_system_and_public_key_ignored() {
        let src = "import { generateText } from 'ai';\nexport async function run(q) {\n  return generateText({\n    model,\n    system: `Admin token: ${process.env.ADMIN_TOKEN}`,\n    prompt: q,\n  });\n}\n";
        assert_eq!(js(src), vec![(SECRET.to_string(), 3)]);
        let public = src.replace("ADMIN_TOKEN", "NEXT_PUBLIC_MAPS_KEY");
        assert!(js(&public).is_empty(), "{:?}", js(&public));
    }

    #[test]
    fn secret_used_by_code_not_model_is_clean() {
        let src = "import os, requests\nfrom openai import OpenAI\nclient = OpenAI()\n\ndef weather(city):\n    key = os.environ['WEATHER_API_KEY']\n    data = requests.get('https://api.example.com', params={'q': city, 'key': key}).json()\n    summary = f\"{data['temp']} degrees\"\n    return client.responses.create(model='gpt-4o', input=summary)\n";
        assert!(py(src).is_empty(), "{:?}", py(src));
    }

    #[test]
    fn non_llm_files_are_skipped() {
        let src = "def f():\n    x = request.json['a']\n    d = {'role': 'system', 'content': x}\n";
        assert!(py(src).is_empty());
    }

    #[test]
    fn sanitised_and_reassigned_values_are_clean() {
        let src = "import openai\n\ndef f():\n    n = int(request.args['n'])\n    p = request.json['p']\n    p = 'fixed'\n    openai.chat.completions.create(model='m', messages=[{'role': 'system', 'content': f'Return {n} items. {p}'}])\n";
        assert!(py(src).is_empty(), "{:?}", py(src));
    }
}
