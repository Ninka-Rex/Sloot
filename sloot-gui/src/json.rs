//! A tiny JSON reader / writer for settings.json (no serde: the GUI keeps its dependencies few).

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(v) => v.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn num(&self) -> Option<f64> {
        match self {
            Value::Num(n) => Some(*n),
            _ => None,
        }
    }
    pub fn bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn arr(&self) -> &[Value] {
        match self {
            Value::Arr(v) => v,
            _ => &[],
        }
    }
    pub fn s(v: &str) -> Value {
        Value::Str(v.to_string())
    }
}

pub fn parse(text: &str) -> Option<Value> {
    let b = text.as_bytes();
    let mut i = 0;
    let v = value(b, &mut i)?;
    ws(b, &mut i);
    (i == b.len()).then_some(v)
}

fn ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && b[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn lit(b: &[u8], i: &mut usize, w: &str) -> bool {
    if b[*i..].starts_with(w.as_bytes()) {
        *i += w.len();
        true
    } else {
        false
    }
}

fn value(b: &[u8], i: &mut usize) -> Option<Value> {
    ws(b, i);
    match *b.get(*i)? {
        b'{' => {
            *i += 1;
            let mut v = Vec::new();
            loop {
                ws(b, i);
                if *b.get(*i)? == b'}' {
                    *i += 1;
                    return Some(Value::Obj(v));
                }
                if !v.is_empty() {
                    if *b.get(*i)? != b',' {
                        return None;
                    }
                    *i += 1;
                    ws(b, i);
                }
                let k = string(b, i)?;
                ws(b, i);
                if *b.get(*i)? != b':' {
                    return None;
                }
                *i += 1;
                v.push((k, value(b, i)?));
            }
        }
        b'[' => {
            *i += 1;
            let mut v = Vec::new();
            loop {
                ws(b, i);
                if *b.get(*i)? == b']' {
                    *i += 1;
                    return Some(Value::Arr(v));
                }
                if !v.is_empty() {
                    if *b.get(*i)? != b',' {
                        return None;
                    }
                    *i += 1;
                }
                v.push(value(b, i)?);
            }
        }
        b'"' => string(b, i).map(Value::Str),
        b't' => lit(b, i, "true").then_some(Value::Bool(true)),
        b'f' => lit(b, i, "false").then_some(Value::Bool(false)),
        b'n' => lit(b, i, "null").then_some(Value::Null),
        _ => {
            let s = *i;
            while *i < b.len() && (b[*i].is_ascii_digit() || matches!(b[*i], b'-' | b'+' | b'.' | b'e' | b'E')) {
                *i += 1;
            }
            std::str::from_utf8(&b[s..*i]).ok()?.parse().ok().map(Value::Num)
        }
    }
}

fn string(b: &[u8], i: &mut usize) -> Option<String> {
    if *b.get(*i)? != b'"' {
        return None;
    }
    *i += 1;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let c = *b.get(*i)?;
        *i += 1;
        match c {
            b'"' => return String::from_utf8(out).ok(),
            b'\\' => {
                let e = *b.get(*i)?;
                *i += 1;
                match e {
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'b' => out.push(8),
                    b'f' => out.push(12),
                    b'u' => {
                        let hex = |i: usize| u32::from_str_radix(std::str::from_utf8(b.get(i..i + 4)?).ok()?, 16).ok();
                        let mut cp = hex(*i)?;
                        *i += 4;
                        if (0xD800..0xDC00).contains(&cp) && b.get(*i..*i + 2) == Some(b"\\u") {
                            let lo = hex(*i + 2)?;
                            *i += 6;
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo.wrapping_sub(0xDC00) & 0x3FF);
                        }
                        let ch = char::from_u32(cp).unwrap_or('\u{FFFD}');
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    other => out.push(other), // " \ /
                }
            }
            _ => out.push(c),
        }
    }
}

pub fn write(v: &Value) -> String {
    let mut s = String::new();
    emit(v, 0, &mut s);
    s.push('\n');
    s
}

fn quote(t: &str, out: &mut String) {
    out.push('"');
    for c in t.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn emit(v: &Value, depth: usize, out: &mut String) {
    let pad = |n: usize, out: &mut String| out.push_str(&"  ".repeat(n));
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Num(n) => out.push_str(&if n.fract() == 0.0 && n.abs() < 1e15 { format!("{}", *n as i64) } else { format!("{n}") }),
        Value::Str(t) => quote(t, out),
        Value::Arr(a) if a.is_empty() => out.push_str("[]"),
        Value::Arr(a) => {
            out.push_str("[\n");
            for (k, x) in a.iter().enumerate() {
                pad(depth + 1, out);
                emit(x, depth + 1, out);
                out.push_str(if k + 1 < a.len() { ",\n" } else { "\n" });
            }
            pad(depth, out);
            out.push(']');
        }
        Value::Obj(o) if o.is_empty() => out.push_str("{}"),
        Value::Obj(o) => {
            out.push_str("{\n");
            for (k, (name, x)) in o.iter().enumerate() {
                pad(depth + 1, out);
                quote(name, out);
                out.push_str(": ");
                emit(x, depth + 1, out);
                out.push_str(if k + 1 < o.len() { ",\n" } else { "\n" });
            }
            pad(depth, out);
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let v = Value::Obj(vec![
            ("a".into(), Value::Str("x\"y\\z\n\u{e9}\u{1F600}".into())),
            ("n".into(), Value::Num(12.0)),
            ("l".into(), Value::Arr(vec![Value::Bool(true), Value::Null, Value::Obj(vec![])])),
        ]);
        assert_eq!(parse(&write(&v)), Some(v));
        assert_eq!(parse("{\"a\": \"\\ud83d\\ude00\"}").unwrap().get("a").unwrap().str(), Some("\u{1F600}"));
        assert!(parse("{\"a\": }").is_none());
    }
}
