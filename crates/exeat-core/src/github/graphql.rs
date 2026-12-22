//! A bounded parser for GraphQL executable documents. Keep field arguments
//! attached to their fields through operation selection and fragment expansion.
use super::{details_from, GithubCall, MERGE_IS_YOURS};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const DEPTH: usize = 48;
const TOKENS: usize = 32_768;

#[derive(Clone, Debug, PartialEq)]
enum Token<'a> {
    Name(&'a str),
    Scalar(Value),
    Spread,
    Punct(u8),
}

fn block_string(raw: &str) -> String {
    let raw = raw.replace("\\\"\"\"", "\"\"\"");
    let mut lines: Vec<_> = raw.split('\n').collect();
    let indent = |line: &str| line.len() - line.trim_start_matches([' ', '\t']).len();
    let min = lines
        .iter()
        .skip(1)
        .filter(|s| indent(s) < s.len())
        .map(|s| indent(s))
        .min()
        .unwrap_or(0);
    for line in lines.iter_mut().skip(1) {
        *line = &line[min.min(line.len())..];
    }
    let nonblank = |s: &&str| indent(s) < s.len();
    match (
        lines.iter().position(nonblank),
        lines.iter().rposition(nonblank),
    ) {
        (Some(first), Some(last)) => lines[first..=last].join("\n"),
        _ => String::new(),
    }
}

fn string(text: &str) -> Option<(String, usize)> {
    if let Some(raw) = text.strip_prefix("\"\"\"") {
        let mut i = 0;
        loop {
            let next = raw.get(i..)?;
            if next.starts_with("\\\"\"\"") {
                i += 4;
            } else if next.starts_with("\"\"\"") {
                return Some((block_string(&raw[..i]), i + 6));
            } else {
                i += next.chars().next()?.len_utf8();
            }
        }
    }
    let mut out = String::new();
    let mut i = 1;
    loop {
        let c = text.get(i..)?.chars().next()?;
        i += c.len_utf8();
        match c {
            '"' => return Some((out, i)),
            '\n' | '\r' => return None,
            '\\' => {
                let escape = *text.as_bytes().get(i)?;
                i += 1;
                if escape == b'u' {
                    if text[i..].starts_with('{') {
                        let (digits, _) = text[i + 1..].split_once('}')?;
                        if digits.is_empty() || !digits.bytes().all(|d| d.is_ascii_hexdigit()) {
                            return None;
                        }
                        out.push(char::from_u32(u32::from_str_radix(digits, 16).ok()?)?);
                        i += digits.len() + 2;
                    } else {
                        let start = i - 2;
                        let high = text.get(i..i + 4)?;
                        if !high.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return None;
                        }
                        i += 4;
                        if (0xd800..=0xdbff).contains(&u16::from_str_radix(high, 16).ok()?) {
                            i += 6;
                        }
                        let escaped = format!("\"{}\"", text.get(start..i)?);
                        out.push_str(&serde_json::from_str::<String>(&escaped).ok()?);
                    }
                } else {
                    out.push(match escape {
                        b'"' => '"',
                        b'/' => '/',
                        b'\\' => '\\',
                        b'b' => '\x08',
                        b'f' => '\x0c',
                        b'r' => '\r',
                        b'n' => '\n',
                        b't' => '\t',
                        _ => return None,
                    });
                }
            }
            _ => out.push(c),
        }
    }
}

fn tokenize(mut text: &str) -> Option<Vec<Token<'_>>> {
    let mut tokens = Vec::new();
    while !text.is_empty() {
        let first = text.as_bytes()[0];
        if matches!(first, b' ' | b'\t' | b'\n' | b',') {
            text = &text[1..];
            continue;
        }
        if let Some(rest) = text.strip_prefix('\u{feff}') {
            text = rest;
            continue;
        }
        if first == b'#' {
            text = &text[text.find('\n').unwrap_or(text.len())..];
            continue;
        }
        let (token, len) = match first {
            b'"' => {
                let (value, len) = string(text)?;
                (Token::Scalar(Value::String(value)), len)
            }
            b'.' if text.starts_with("...") => (Token::Spread, 3),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let len = text
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .count();
                (Token::Name(&text[..len]), len)
            }
            b'0'..=b'9' | b'-' => {
                let len = text
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || b".-+_".contains(b))
                    .count();
                (
                    Token::Scalar(Value::Number(serde_json::from_str(&text[..len]).ok()?)),
                    len,
                )
            }
            c if b"{}()[]:$!=@".contains(&c) => (Token::Punct(c), 1),
            _ => return None,
        };
        if tokens.len() == TOKENS {
            return None;
        }
        tokens.push(token);
        text = &text[len..];
    }
    Some(tokens)
}

type Args<'a> = BTreeMap<&'a str, Input<'a>>;
enum Input<'a> {
    Variable(&'a str),
    Object(Args<'a>),
    Scalar(Value),
    // Lists and enum literals are valid in queries, but cannot supply PR
    // preview strings or booleans.
    Other,
}

struct Field<'a> {
    name: &'a str,
    args: Args<'a>,
    children: Vec<Selection<'a>>,
}
enum Selection<'a> {
    Field(Field<'a>),
    Spread(&'a str),
    Inline(Vec<Selection<'a>>),
}
struct Operation<'a> {
    kind: &'a str,
    defaults: Args<'a>,
    selections: Vec<Selection<'a>>,
}
#[derive(Default)]
struct Document<'a> {
    operations: BTreeMap<Option<&'a str>, Operation<'a>>,
    fragments: BTreeMap<&'a str, Vec<Selection<'a>>>,
}

struct Parser<'a> {
    tokens: std::iter::Peekable<std::vec::IntoIter<Token<'a>>>,
}

impl<'a> Parser<'a> {
    fn eat(&mut self, token: Token<'a>) -> bool {
        self.tokens.next_if_eq(&token).is_some()
    }
    fn expect(&mut self, c: u8) -> Option<()> {
        self.eat(Token::Punct(c)).then_some(())
    }
    fn name(&mut self) -> Option<&'a str> {
        match self.tokens.next()? {
            Token::Name(name) => Some(name),
            _ => None,
        }
    }
    fn input(&mut self, depth: usize, constant: bool) -> Option<Input<'a>> {
        if depth > DEPTH {
            return None;
        }
        Some(match self.tokens.next()? {
            Token::Punct(b'$') if !constant => Input::Variable(self.name()?),
            Token::Punct(b'{') => Input::Object(self.entries(b'}', depth, constant)?),
            Token::Punct(b'[') => {
                while !self.eat(Token::Punct(b']')) {
                    self.input(depth + 1, constant)?;
                }
                Input::Other
            }
            Token::Scalar(v) => Input::Scalar(v),
            Token::Name("true") => Input::Scalar(Value::Bool(true)),
            Token::Name("false") => Input::Scalar(Value::Bool(false)),
            Token::Name("null") => Input::Scalar(Value::Null),
            Token::Name(_) => Input::Other,
            _ => return None,
        })
    }
    fn entries(&mut self, end: u8, depth: usize, constant: bool) -> Option<Args<'a>> {
        let mut args = Args::new();
        while !self.eat(Token::Punct(end)) {
            let name = self.name()?;
            self.expect(b':')?;
            if args
                .insert(name, self.input(depth + 1, constant)?)
                .is_some()
            {
                return None;
            }
        }
        Some(args)
    }
    fn arguments(&mut self, constant: bool) -> Option<Args<'a>> {
        if !self.eat(Token::Punct(b'(')) {
            return Some(Args::new());
        }
        let args = self.entries(b')', 0, constant)?;
        (!args.is_empty()).then_some(args)
    }
    fn directives(&mut self, constant: bool) -> Option<()> {
        while self.eat(Token::Punct(b'@')) {
            self.name()?;
            self.arguments(constant)?;
        }
        Some(())
    }
    fn variables(&mut self) -> Option<Args<'a>> {
        let mut defaults = Args::new();
        if self.eat(Token::Punct(b'(')) {
            loop {
                self.expect(b'$')?;
                let name = self.name()?;
                self.expect(b':')?;
                let mut lists = 0;
                while self.eat(Token::Punct(b'[')) {
                    lists += 1;
                }
                self.name()?;
                self.eat(Token::Punct(b'!'));
                for _ in 0..lists {
                    self.expect(b']')?;
                    self.eat(Token::Punct(b'!'));
                }
                let default = if self.eat(Token::Punct(b'=')) {
                    self.input(0, true)?
                } else {
                    Input::Other
                };
                if defaults.insert(name, default).is_some() {
                    return None;
                }
                self.directives(true)?;
                if self.eat(Token::Punct(b')')) {
                    break;
                }
            }
        }
        Some(defaults)
    }
    fn selections(&mut self, depth: usize) -> Option<Vec<Selection<'a>>> {
        if depth > DEPTH {
            return None;
        }
        self.expect(b'{')?;
        let mut selections = Vec::new();
        while !self.eat(Token::Punct(b'}')) {
            let selection = if self.eat(Token::Spread) {
                if self.eat(Token::Name("on")) {
                    self.name()?;
                } else if matches!(self.tokens.peek(), Some(Token::Name(_))) {
                    let name = self.name()?;
                    self.directives(false)?;
                    selections.push(Selection::Spread(name));
                    continue;
                }
                self.directives(false)?;
                Selection::Inline(self.selections(depth + 1)?)
            } else {
                let mut name = self.name()?;
                if self.eat(Token::Punct(b':')) {
                    name = self.name()?;
                }
                let args = self.arguments(false)?;
                self.directives(false)?;
                let children = if self.tokens.peek() == Some(&Token::Punct(b'{')) {
                    self.selections(depth + 1)?
                } else {
                    Vec::new()
                };
                Selection::Field(Field {
                    name,
                    args,
                    children,
                })
            };
            selections.push(selection);
        }
        (!selections.is_empty()).then_some(selections)
    }
    fn document(mut self) -> Option<Document<'a>> {
        let mut doc = Document::default();
        while self.tokens.peek().is_some() {
            if self.eat(Token::Name("fragment")) {
                let name = self.name()?;
                if name == "on" || !self.eat(Token::Name("on")) {
                    return None;
                }
                self.name()?;
                self.directives(false)?;
                if doc.fragments.insert(name, self.selections(0)?).is_some() {
                    return None;
                }
                continue;
            }
            let (kind, name, defaults) = if self.tokens.peek() == Some(&Token::Punct(b'{')) {
                ("query", None, Args::new())
            } else {
                let kind = self.name()?;
                if !matches!(kind, "query" | "mutation" | "subscription") {
                    return None;
                }
                let name = if matches!(self.tokens.peek(), Some(Token::Name(_))) {
                    Some(self.name()?)
                } else {
                    None
                };
                let defaults = self.variables()?;
                self.directives(false)?;
                (kind, name, defaults)
            };
            let op = Operation {
                kind,
                defaults,
                selections: self.selections(0)?,
            };
            if doc.operations.insert(name, op).is_some() {
                return None;
            }
        }
        if doc.operations.len() > 1 && doc.operations.contains_key(&None) {
            return None;
        }
        Some(doc)
    }
}

// Limit both depth and total work across fragment edges, including cycles
// and documents that expand exponentially.
fn visit<'a>(
    doc: &'a Document<'a>,
    set: &'a [Selection<'a>],
    depth: usize,
    level: usize,
    budget: &mut usize,
    field: &mut impl FnMut(usize, &'a Field<'a>) -> Option<()>,
) -> Option<()> {
    if depth > DEPTH {
        return None;
    }
    for selection in set {
        *budget = budget.checked_sub(1)?;
        match selection {
            Selection::Field(f) => {
                field(level, f)?;
                visit(doc, &f.children, depth + 1, level + 1, budget, field)?;
            }
            Selection::Inline(set) => visit(doc, set, depth + 1, level, budget, field)?,
            Selection::Spread(name) => visit(
                doc,
                doc.fragments.get(name)?,
                depth + 1,
                level,
                budget,
                field,
            )?,
        }
    }
    Some(())
}

// PR input is a flat object. Only resolve the selected field's argument
// and its scalar members. Other variables never contribute to the card.
fn pr_input(input: &Input<'_>, vars: &Value, defaults: &Args<'_>) -> Option<Value> {
    let mut input = input;
    if let Input::Variable(name) = input {
        let default = defaults.get(name)?;
        if let Some(value) = vars.get(*name) {
            return Some(value.clone());
        }
        input = default;
    }
    let Input::Object(fields) = input else {
        return None;
    };
    let mut object = Map::new();
    for (key, value) in fields {
        let scalar = match value {
            Input::Scalar(v) => v,
            Input::Variable(name) => {
                let default = defaults.get(name)?;
                match vars.get(*name) {
                    Some(v) if !v.is_object() && !v.is_array() => v,
                    None => match default {
                        Input::Scalar(v) => v,
                        Input::Other => continue,
                        _ => return None,
                    },
                    _ => return None,
                }
            }
            _ => return None,
        };
        if !matches!(
            *key,
            "repositoryId"
                | "title"
                | "body"
                | "baseRefName"
                | "headRefName"
                | "draft"
                | "clientMutationId"
                | "maintainerCanModify"
        ) {
            return None;
        }
        object.insert((*key).into(), scalar.clone());
    }
    Some(Value::Object(object))
}

fn inspect(envelope: Value) -> Option<GithubCall> {
    let query = envelope
        .get("query")?
        .as_str()?
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let doc = Parser {
        tokens: tokenize(&query)?.into_iter().peekable(),
    }
    .document()?;
    let op = match envelope.get("operationName") {
        None | Some(Value::Null) if doc.operations.len() == 1 => doc.operations.values().next()?,
        Some(Value::String(name)) => doc.operations.get(&Some(name.as_str()))?,
        _ => return None,
    };
    let mut root = None;
    let mut budget = TOKENS;
    visit(
        &doc,
        &op.selections,
        0,
        0,
        &mut budget,
        &mut |level, field| {
            if op.kind == "mutation" {
                if level == 0 {
                    if root.replace(field).is_some() {
                        return None;
                    }
                } else if !matches!(
                    field.name,
                    "__typename"
                        | "clientMutationId"
                        | "pullRequest"
                        | "id"
                        | "url"
                        | "number"
                        | "title"
                        | "body"
                        | "state"
                        | "isDraft"
                        | "baseRefName"
                        | "headRefName"
                ) {
                    return None;
                }
            }
            Some(())
        },
    )?;
    if op.kind == "query" {
        return Some(GithubCall::Read);
    }
    if op.kind != "mutation" {
        return None;
    }
    let field = root?;
    match field.name {
        "createPullRequest" if field.args.len() == 1 => {
            let vars = envelope.get("variables").unwrap_or(&Value::Null);
            if !vars.is_null() && !vars.is_object() {
                return None;
            }
            let input = pr_input(field.args.get("input")?, vars, &op.defaults)?;
            let repo = input.get("repositoryId")?.as_str()?;
            if repo.is_empty() || input.get("headRepositoryId").is_some() {
                return None;
            }
            let mut details = details_from(&input, "headRefName", "baseRefName")?;
            details.repository_id = Some(repo.to_string());
            Some(GithubCall::OpenPullRequest(details))
        }
        "mergePullRequest" | "enablePullRequestAutoMerge" => {
            Some(GithubCall::Refused(MERGE_IS_YOURS.into()))
        }
        "addComment" => Some(GithubCall::Refused(
            "The comment's subject could not be verified against a chosen repository.".into(),
        )),
        _ => None,
    }
}

/// True when the document parses and every operation is a query.
/// A mutation or subscription anywhere, including an unselected operation
/// in a multi-operation document, is rejected.
pub fn graphql_only_queries(query: &str) -> bool {
    let query = query.replace("\r\n", "\n").replace('\r', "\n");
    let Some(tokens) = tokenize(&query) else {
        return false;
    };
    let Some(doc) = (Parser {
        tokens: tokens.into_iter().peekable(),
    })
    .document() else {
        return false;
    };
    !doc.operations.is_empty() && doc.operations.values().all(|op| op.kind == "query")
}

pub fn classify_graphql(body: &[u8]) -> GithubCall {
    // Bound AST allocations independently of the proxy's pack/body limit.
    (body.len() <= 1024 * 1024)
        .then(|| serde_json::from_slice(body).ok())
        .flatten()
        .and_then(inspect)
        .unwrap_or_else(|| {
            GithubCall::Refused("That GitHub operation couldn't be verified.".into())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn call(query: &str, op: Option<&str>, vars: Value) -> GithubCall {
        classify_graphql(
            &serde_json::to_vec(&json!({"query":query,"operationName":op,"variables":vars}))
                .unwrap(),
        )
    }
    #[test]
    fn operation_selection_respects_every_line_terminator() {
        for newline in ["\r", "\r\n", "\n"] {
            let doc = format!("\u{feff}query Info {{viewer {{login}}}} # end{newline}mutation Change {{...F}} fragment F on Mutation {{ ... on Mutation {{ action: mergePullRequest {{clientMutationId}} }} }}");
            for op in [Some("Change"), Some("Missing"), None] {
                assert!(matches!(
                    call(&doc, op, Value::Null),
                    GithubCall::Refused(_)
                ));
            }
            assert_eq!(call(&doc, Some("Info"), Value::Null), GithubCall::Read);
            let regular = format!("query {{ field(arg: \"first{newline}second\") }}");
            assert!(matches!(
                call(&regular, None, Value::Null),
                GithubCall::Refused(_)
            ));
        }
    }
    #[test]
    fn fragment_and_alias_preserve_the_actual_argument_and_preview() {
        let query = "mutation Open($pr: CreatePullRequestInput!) {... on Mutation {...OpenFields}} fragment OpenFields on Mutation {alias: createPullRequest(input:$pr) {pullRequest {url}}}";
        let vars = json!({"a":{"title":"decoy","repositoryId":"R_other"}, "pr":{"title":"actual","headRefName":"topic","baseRefName":"main","repositoryId":"R_target","draft":true}});
        let GithubCall::OpenPullRequest(pr) = call(query, Some("Open"), vars.clone()) else {
            panic!()
        };
        assert_eq!(
            (
                pr.title.as_str(),
                pr.head.as_str(),
                pr.base.as_str(),
                pr.repository_id.as_deref(),
                pr.draft
            ),
            ("actual", "topic", "main", Some("R_target"), true)
        );
        let mut missing = vars;
        missing.as_object_mut().unwrap().remove("pr");
        assert!(matches!(call(query, None, missing), GithubCall::Refused(_)));
    }
    #[test]
    fn inline_input_decodes_strings_block_indentation_and_variable_defaults() {
        let query = r#"mutation Open($branch:String! = "topic") {
            createPullRequest(input:{title:"t\u00e9\u{1F60A}", body:"""
                first
                  second \"""
                """, headRefName:$branch, baseRefName:"main",repositoryId:"R"}) {pullRequest {url}}
        }"#;
        for end in ["\r", "\r\n", "\n"] {
            let GithubCall::OpenPullRequest(pr) = call(&query.replace('\n', end), None, json!({}))
            else {
                panic!()
            };
            assert_eq!(
                (pr.title.as_str(), pr.body.as_str(), pr.head.as_str()),
                ("té😊", "first\n  second \"\"\"", "topic")
            );
        }
    }
    #[test]
    fn unresolvable_fragments_and_extra_mutation_fields_fail_closed() {
        for doc in [
            "query A {x} query B {y}",
            "subscription S {event}",
            "mutation M {...A} fragment A on Mutation {...A}",
            "mutation M {...Missing}",
            "mutation M {createPullRequest(input:$pr) {result:deleteBranch}}",
            "mutation M {createPullRequest(input:$pr) {id} ...Extra} fragment Extra on Mutation {changed:deleteRef {id}}",
            "mutation M {createPullRequest(input:$pr) {id} unknown {id}}",
            "query A {x} query A {y}",
        ] {
            assert!(matches!(call(doc,None,Value::Null), GithubCall::Refused(_)), "{doc}");
        }
    }
}
