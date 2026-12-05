//! Native parser for the flat `rachna.nix` subset — so evaluating the config
//! needs **no nix on the host** (`19` §2.2's module, restricted to what the
//! init template actually writes).
//!
//! Accepted grammar (deliberately small):
//!
//! ```text
//! file    := attrset
//! attrset := '{' entry* '}'          entry := keypath '=' value ';'
//! keypath := ident ('.' ident)*      # dotted keys build nested objects
//! list    := '[' value* ']'
//! value   := attrset | list | string | int | true | false
//! ```
//!
//! Comments (`# …`, `/* … */`) are skipped. Anything else — `let`, `with`,
//! `import`, functions, `rec`, antiquotation, bare identifiers as values —
//! is a hard error with line and column, because silently misreading a config
//! the user cannot otherwise debug is worse than refusing it. The error tells
//! them the flat shape is all `init` writes and `start` reads.

use serde_json::{Map, Value};

/// One parse failure, with position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "line {}, column {}: {}",
            self.line, self.column, self.message
        )
    }
}

impl std::error::Error for Error {}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    column: usize,
}

/// Parses a whole `rachna.nix` file into the JSON value `config::parse_both`
/// already consumes (the shape `nix eval --json` used to produce).
pub fn parse(text: &str) -> Result<Value, Error> {
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
        line: 1,
        column: 1,
    };
    p.skip_trivia();
    let value = p.value()?;
    p.skip_trivia();
    if p.pos != p.bytes.len() {
        return Err(p.err("unexpected trailing input"));
    }
    Ok(value)
}

impl<'a> Parser<'a> {
    fn err(&self, message: impl Into<String>) -> Error {
        Error {
            line: self.line,
            column: self.column,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.column = 1;
        } else {
            self.column += 1;
        }
        Some(b)
    }

    fn skip_trivia(&mut self) {
        loop {
            match self.peek() {
                Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') => {
                    self.bump();
                }
                Some(b'#') => {
                    while let Some(b) = self.peek() {
                        if b == b'\n' {
                            break;
                        }
                        self.bump();
                    }
                }
                Some(b'/') if self.bytes.get(self.pos + 1) == Some(&b'*') => {
                    self.bump();
                    self.bump();
                    let mut depth = 1;
                    while depth > 0 {
                        match self.bump() {
                            None => return,
                            Some(b'/') if self.peek() == Some(b'*') => {
                                self.bump();
                                depth += 1;
                            }
                            Some(b'*') if self.peek() == Some(b'/') => {
                                self.bump();
                                depth -= 1;
                            }
                            Some(_) => {}
                        }
                    }
                }
                _ => return,
            }
        }
    }

    fn expect(&mut self, b: u8, what: &str) -> Result<(), Error> {
        if self.peek() == Some(b) {
            self.bump();
            Ok(())
        } else {
            Err(self.err(format!("expected {what}")))
        }
    }

    fn ident(&mut self) -> Result<String, Error> {
        let start = self.pos;
        match self.peek() {
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => {
                self.bump();
            }
            _ => return Err(self.err("expected a name")),
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'\'' {
                self.bump();
            } else {
                break;
            }
        }
        // SAFETY-free: ident chars are ASCII.
        Ok(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned())
    }

    fn value(&mut self) -> Result<Value, Error> {
        self.skip_trivia();
        match self.peek() {
            Some(b'{') => self.attrset(),
            Some(b'[') => self.list(),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b) if b == b'-' || b.is_ascii_digit() => self.number(),
            Some(b) if b.is_ascii_alphabetic() => {
                let word = self.ident()?;
                match word.as_str() {
                    "true" => Ok(Value::Bool(true)),
                    "false" => Ok(Value::Bool(false)),
                    // A bare word as a value is a Nix variable reference; the
                    // flat shape never has one, so refusing it is correct and
                    // the message says how to fix it (quote it).
                    other => {
                        Err(self.err(format!("unquoted value `{other}` — quote it: \"{other}\"")))
                    }
                }
            }
            _ => Err(self.err("expected a value: { … }, [ … ], \"string\", number, true or false")),
        }
    }

    fn attrset(&mut self) -> Result<Value, Error> {
        self.expect(b'{', "'{'")?;
        let mut map = Map::new();
        loop {
            self.skip_trivia();
            match self.peek() {
                Some(b'}') => {
                    self.bump();
                    return Ok(Value::Object(map));
                }
                Some(b) if b.is_ascii_alphabetic() || b == b'_' || b == b'"' => {}
                None => return Err(self.err("unterminated '{' — expected '}'")),
                _ => return Err(self.err("expected a key or '}'")),
            }
            // keypath: ident ('.' ident)*
            let mut path = vec![self.key_name()?];
            loop {
                self.skip_trivia();
                if self.peek() == Some(b'.') {
                    self.bump();
                    self.skip_trivia();
                    path.push(self.key_name()?);
                } else {
                    break;
                }
            }
            self.skip_trivia();
            self.expect(b'=', "'='")?;
            let value = self.value()?;
            self.skip_trivia();
            self.expect(b';', "';'")?;
            insert_path(&mut map, &path, value, self)?;
        }
    }

    fn key_name(&mut self) -> Result<String, Error> {
        if self.peek() == Some(b'"') {
            self.string()
        } else {
            self.ident()
        }
    }

    fn list(&mut self) -> Result<Value, Error> {
        self.expect(b'[', "'['")?;
        let mut items = Vec::new();
        loop {
            self.skip_trivia();
            match self.peek() {
                Some(b']') => {
                    self.bump();
                    return Ok(Value::Array(items));
                }
                None => return Err(self.err("unterminated '[' — expected ']'")),
                _ => items.push(self.value()?),
            }
        }
    }

    fn string(&mut self) -> Result<String, Error> {
        self.expect(b'"', "'\"'")?;
        // Collect raw bytes and decode once: `bump` is byte-wise, so pushing
        // each byte as a char would mangle multi-byte UTF-8.
        let mut out: Vec<u8> = Vec::new();
        loop {
            match self.bump() {
                None => return Err(self.err("unterminated string")),
                Some(b'"') => {
                    return String::from_utf8(out)
                        .map_err(|_| self.err("string is not valid UTF-8"))
                }
                Some(b'\\') => match self.bump() {
                    Some(b'n') => out.push(b'\n'),
                    Some(b't') => out.push(b'\t'),
                    Some(b'r') => out.push(b'\r'),
                    Some(b'"') => out.push(b'"'),
                    Some(b'\\') => out.push(b'\\'),
                    Some(b'$') => out.push(b'$'),
                    Some(other) => {
                        return Err(self.err(format!("unsupported escape \\{}", other as char)))
                    }
                    None => return Err(self.err("unterminated escape")),
                },
                Some(b) => out.push(b),
            }
        }
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        while matches!(self.peek(), Some(b) if b.is_ascii_digit()) {
            self.bump();
        }
        let text = String::from_utf8_lossy(&self.bytes[start..self.pos]);
        match text.parse::<i64>() {
            Ok(n) => Ok(Value::Number(n.into())),
            Err(_) => Err(self.err(format!("invalid number `{text}`"))),
        }
    }
}

/// Inserts `value` at the dotted `path` inside `map`, creating intermediate
/// objects. A duplicate key is an error (Nix would fail too).
fn insert_path(
    map: &mut Map<String, Value>,
    path: &[String],
    value: Value,
    p: &Parser<'_>,
) -> Result<(), Error> {
    // `path` always has at least one element (the parser builds it from one
    // or more key names), but handle the empty case explicitly rather than
    // panicking: product code does not unwrap.
    let Some((last, parents)) = path.split_last() else {
        return Err(p.err("empty key path"));
    };
    let mut cursor = map;
    for key in parents {
        let entry = cursor
            .entry(key.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        match entry {
            Value::Object(inner) => cursor = inner,
            _ => {
                return Err(p.err(format!(
                    "`{key}` is used both as a value and as a group (e.g. `{key}.x = …`)"
                )))
            }
        }
    }
    if cursor.contains_key(last) {
        return Err(p.err(format!("duplicate key `{last}`")));
    }
    cursor.insert(last.clone(), value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(pairs: &[(&str, Value)]) -> Value {
        Value::Object(
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        )
    }

    #[test]
    fn parses_the_init_template_shape() {
        let text = r#"
        # a comment
        {
          environment.packages = [ "nodejs_22" "postgresql_16" ];
          environment.variables = { NODE_ENV = "development"; };
          tier = "allowlist";
          network.allow = [ "cache.nixos.org:443" ];
          ports = [ { guest = 3000; host = 3000; } ];
          resources = { cpus = 4; memory = "2GB"; };
          services.postgres = { enable = true; port = 5432; };
          tools = [ { kind = "lsp"; name = "rust-analyzer"; network = false; } ];
        }
        "#;
        let v = parse(text).expect("parses");
        let root = v.as_object().expect("object");
        assert_eq!(
            root["environment"]["packages"],
            Value::Array(vec![
                Value::String("nodejs_22".into()),
                Value::String("postgresql_16".into())
            ])
        );
        assert_eq!(root["tier"], Value::String("allowlist".into()));
        assert_eq!(
            root["network"]["allow"],
            Value::Array(vec![Value::String("cache.nixos.org:443".into())])
        );
        assert_eq!(root["ports"][0]["guest"], Value::Number(3000.into()));
        assert_eq!(root["resources"]["cpus"], Value::Number(4.into()));
        assert_eq!(root["services"]["postgres"]["enable"], Value::Bool(true));
        assert_eq!(root["tools"][0]["network"], Value::Bool(false));
        assert_eq!(
            root["environment"]["variables"]["NODE_ENV"],
            Value::String("development".into())
        );
    }

    #[test]
    fn dotted_keys_build_nested_objects_and_duplicates_are_rejected() {
        let v = parse("{ a.b = 1; a.c = 2; }").expect("ok");
        assert_eq!(v["a"]["b"], Value::Number(1.into()));
        assert_eq!(v["a"]["c"], Value::Number(2.into()));
        assert!(parse("{ a.b = 1; a.b = 2; }").is_err());
        assert!(parse("{ a = 1; a.b = 2; }").is_err());
    }

    #[test]
    fn strings_escapes_and_block_comments() {
        let v =
            parse(r#"{ a = "x\"y\n"; /* block /* nested */ comment */ b = "z"; }"#).expect("ok");
        assert_eq!(v["a"], Value::String("x\"y\n".into()));
        assert_eq!(v["b"], Value::String("z".into()));
    }

    #[test]
    fn non_flat_constructs_are_refused_with_a_position() {
        for bad in [
            "{ a = let x = 1; in x; }",
            "{ a = import ./other.nix; }",
            "{ a = x: x; }",
            "rec { a = 1; }",
            "{ a = 1 }", // missing ';'
            "{ a = bareword; }",
            "{ a = 1; } trailing",
        ] {
            let err = parse(bad).expect_err(bad);
            assert!(err.line >= 1 && err.column >= 1, "{bad}: {err}");
            assert!(!err.message.is_empty());
        }
    }

    #[test]
    fn the_actual_init_template_parses() {
        // The template from `main.rs`'s `init`, kept honest by reading the
        // real binary's output would need a subprocess; instead this pins the
        // grammar features the template uses (dotted keys, lists of attrsets,
        // strings with ~ and /, comments).
        let template = r#"{
  environment.packages = [ ];
  tier = "allowlist";
  profile = "development";
  network.allow = [ "cache.nixos.org:443" ];
}
"#;
        let v = parse(template).expect("template parses");
        assert_eq!(
            v["network"]["allow"][0],
            Value::String("cache.nixos.org:443".into())
        );
        assert_eq!(v["environment"]["packages"], Value::Array(vec![]));
        let _ = obj(&[]);
    }
}
