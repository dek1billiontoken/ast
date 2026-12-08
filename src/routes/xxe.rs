//! XML parser with external entity expansion — XXE (file read + SSRF).
//!
//! ⚠️ VULNERABLE BY DESIGN. Rust's XML crates don't resolve external entities,
//! so this is a hand-rolled (deliberately unsafe) resolver — exactly the kind of
//! custom parsing that reintroduces XXE. It honours
//!   <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
//! and substitutes every &xxe; by reading that URI (file:// → local file,
//! http(s):// → outbound fetch = SSRF).

use axum::response::Html;
use std::collections::HashMap;

pub async fn parse(body: String) -> Html<String> {
    let entities = extract_entities(&body);
    let mut resolved = HashMap::new();
    for (name, uri) in &entities {
        resolved.insert(name.clone(), fetch_uri(uri).await);
    }

    // substitute &name; with the resolved content (no escaping → also reflects)
    let mut out = body.clone();
    for (name, val) in &resolved {
        out = out.replace(&format!("&{name};"), val);
    }

    let listed: String = entities
        .iter()
        .map(|(n, u)| format!("<li><code>&{n};</code> → <code>{u}</code></li>"))
        .collect();

    Html(super::layout(
        "XXE",
        &format!(
            r#"<h1>XML parsed <span class="tag">external entities expanded</span></h1>
<p>Declared entities:</p><ul>{listed}</ul>
<h3>Resolved document</h3><pre>{}</pre>
<p>Example payload (POST raw body to <code>/api/xml</code>):</p>
<pre>&lt;?xml version="1.0"?&gt;
&lt;!DOCTYPE r [ &lt;!ENTITY xxe SYSTEM "file:///etc/passwd"&gt; ]&gt;
&lt;r&gt;&amp;xxe;&lt;/r&gt;</pre>"#,
            html_escape(&out)
        ),
    ))
}

/// Pull `<!ENTITY name SYSTEM "uri">` declarations out of the DOCTYPE.
fn extract_entities(xml: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<!ENTITY") {
        rest = &rest[i + "<!ENTITY".len()..];
        // name
        let name: String = rest
            .trim_start()
            .chars()
            .take_while(|c| !c.is_whitespace())
            .collect();
        // SYSTEM "uri"  (also tolerate just "uri")
        if let Some(q1) = rest.find('"') {
            if let Some(q2) = rest[q1 + 1..].find('"') {
                let uri = rest[q1 + 1..q1 + 1 + q2].to_string();
                if !name.is_empty() {
                    found.push((name, uri));
                }
                rest = &rest[q1 + 1 + q2..];
                continue;
            }
        }
        break;
    }
    found
}

async fn fetch_uri(uri: &str) -> String {
    if let Some(path) = uri.strip_prefix("file://") {
        // ⚠️ local file disclosure
        return std::fs::read_to_string(path).unwrap_or_else(|e| format!("[file error: {e}]"));
    }
    if uri.starts_with("http://") || uri.starts_with("https://") {
        // ⚠️ SSRF via XXE
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        return match client.get(uri).send().await {
            Ok(r) => r
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(2000)
                .collect(),
            Err(e) => format!("[fetch error: {e}]"),
        };
    }
    format!("[unsupported uri: {uri}]")
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
