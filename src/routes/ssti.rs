//! Template renderer that evaluates user expressions — SSTI (→ RCE).
//!
//! ⚠️ VULNERABLE BY DESIGN: `{{ ... }}` blocks in user input are evaluated, not
//! escaped. The classic probe `{{7*7}}` returns 49; `{{exec('id')}}` runs a
//! shell command; `{{read('/etc/passwd')}}` reads a file.

use axum::{extract::Query, response::Html};
use serde::Deserialize;
use std::process::Command;

#[derive(Deserialize)]
pub struct TmplQ {
    #[serde(default = "default_tmpl")]
    pub tmpl: String,
}

fn default_tmpl() -> String {
    "Hello {{ name }}, 7*7 = {{7*7}}".to_string()
}

pub async fn render(Query(q): Query<TmplQ>) -> Html<String> {
    let rendered = eval_template(&q.tmpl);
    Html(super::layout(
        "SSTI",
        &format!(
            r#"<h1>Template render <span class="tag">expressions evaluated</span></h1>
<form method="get" action="/api/render">
  <input name="tmpl" value="{}" size="60">
  <button>Render</button>
</form>
<h3>Output</h3><div>{}</div>
<p>Try: <code>{{{{7*7}}}}</code> · <code>{{{{exec('id')}}}}</code> ·
<code>{{{{read('/etc/passwd')}}}}</code></p>"#,
            html_escape(&q.tmpl),
            rendered // rendered unescaped (also XSS)
        ),
    ))
}

/// Replace every `{{ expr }}` with the evaluated result.
fn eval_template(t: &str) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        if let Some(end) = rest.find("}}") {
            let expr = rest[..end].trim();
            out.push_str(&eval_expr(expr));
            rest = &rest[end + 2..];
        } else {
            out.push_str("{{");
            break;
        }
    }
    out.push_str(rest);
    out
}

fn eval_expr(expr: &str) -> String {
    // function calls: exec('...') / read('...')
    if let Some(arg) = call_arg(expr, "exec") {
        // ⚠️ RCE
        let o = Command::new("sh").arg("-c").arg(&arg).output();
        return match o {
            Ok(o) => format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => format!("[exec error: {e}]"),
        };
    }
    if let Some(arg) = call_arg(expr, "read") {
        // ⚠️ file read
        return std::fs::read_to_string(&arg).unwrap_or_else(|e| format!("[read error: {e}]"));
    }
    // simple integer arithmetic (so {{7*7}} -> 49, the classic SSTI signal)
    if let Some(v) = eval_arith(expr) {
        return v.to_string();
    }
    // otherwise echo the raw expression (unescaped → reflected)
    expr.to_string()
}

fn call_arg(expr: &str, name: &str) -> Option<String> {
    let p = format!("{name}(");
    let inner = expr.strip_prefix(&p)?.strip_suffix(')')?;
    Some(
        inner
            .trim()
            .trim_matches(|c| c == '\'' || c == '"')
            .to_string(),
    )
}

/// Tiny left-to-right evaluator for + - * / over integers.
fn eval_arith(expr: &str) -> Option<i64> {
    let expr = expr.replace(' ', "");
    if !expr
        .chars()
        .all(|c| c.is_ascii_digit() || "+-*/".contains(c))
        || expr.is_empty()
    {
        return None;
    }
    let mut num = String::new();
    let mut acc: Option<i64> = None;
    let mut op = '+';
    let mut chars = expr.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            num.push(c);
            chars.next();
        } else {
            apply(&mut acc, &mut op, &num)?;
            num.clear();
            op = c;
            chars.next();
        }
    }
    apply(&mut acc, &mut op, &num)?;
    acc
}

fn apply(acc: &mut Option<i64>, op: &mut char, num: &str) -> Option<()> {
    if num.is_empty() {
        return Some(());
    }
    let n: i64 = num.parse().ok()?;
    *acc = Some(match (*acc, *op) {
        (None, _) => n,
        (Some(a), '+') => a + n,
        (Some(a), '-') => a - n,
        (Some(a), '*') => a * n,
        (Some(a), '/') => a.checked_div(n)?,
        (Some(a), _) => a + n,
    });
    Some(())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
