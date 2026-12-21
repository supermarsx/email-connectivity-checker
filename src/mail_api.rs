//! Single explicit, read-only HTTPS operation. No discovery fan-out, retries or redirects.
use reqwest::{blocking::Client, redirect::Policy};
use serde::Deserialize;
use std::{io::Read, time::Duration};
use url::Url;

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const GRAPH: &str = "https://graph.microsoft.com/v1.0/me/mailFolders/inbox?$select=id";
const GET_FOLDER: &str = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><s:Body><m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape><m:FolderIds><t:DistinguishedFolderId Id="inbox"/></m:FolderIds></m:GetFolder></s:Body></s:Envelope>"#;
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Kind {
    Jmap,
    Ews,
    Graph,
}
fn endpoint(kind: Kind, input: Option<&str>) -> Result<Url, &'static str> {
    let raw = match (kind, input) {
        (Kind::Graph, None) => GRAPH,
        (Kind::Graph, Some(_)) => return Err("Graph uses its fixed public-cloud endpoint"),
        (_, Some(value)) => value,
        _ => return Err("An exact HTTPS endpoint is required"),
    };
    let u = Url::parse(raw).map_err(|_| "Invalid endpoint")?;
    if u.scheme() != "https"
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.host().is_none()
    {
        return Err("HTTPS endpoint without embedded credentials or fragment required");
    }
    Ok(u)
}
fn nonempty(v: Option<&serde_json::Value>) -> bool {
    v.and_then(|x| x.as_str())
        .is_some_and(|s| !s.trim().is_empty())
}
fn jmap_session(v: &serde_json::Value) -> bool {
    let Some(c) = v["capabilities"].as_object() else {
        return false;
    };
    if !c.get(CORE).is_some_and(|x| x.is_object()) || !c.get(MAIL).is_some_and(|x| x.is_object()) {
        return false;
    }
    let Some(accounts) = v["accounts"].as_object() else {
        return false;
    };
    let api = v["apiUrl"].as_str().and_then(|u| Url::parse(u).ok());
    api.is_some_and(|u| u.scheme() == "https" && u.host().is_some())
        && accounts.values().any(|a| {
            a.get("accountCapabilities")
                .and_then(|c| c.get(MAIL))
                .is_some_and(|m| m.is_object())
        })
}
// Errors never include requests, response bodies, endpoint userinfo or tokens.
fn validate(kind: Kind, status: u16, body: &[u8]) -> Result<&'static str, &'static str> {
    match status {
        200 => {}
        401 => return Err("Authentication required or rejected"),
        403 => return Err("Access denied"),
        300..=399 => return Err("Redirect refused"),
        _ => return Err("No successful protocol response"),
    }
    match kind {
        Kind::Ews => {
            if std::str::from_utf8(body)
                .ok()
                .is_some_and(|s| crate::ews_response::successful_folder_read(status, s))
            {
                Ok("EWS GetFolder succeeded (inbox ID only); mailbox sync not tested")
            } else {
                Err("No successful EWS GetFolder response")
            }
        }
        Kind::Graph | Kind::Jmap => {
            let mut de = serde_json::Deserializer::from_slice(body);
            let v = serde_json::Value::deserialize(&mut de).map_err(|_| "Invalid JSON response")?;
            de.end().map_err(|_| "Invalid JSON response")?;
            if let Kind::Graph = kind {
                if v.get("error").is_none() && nonempty(v.get("id")) {
                    Ok("Graph delegated inbox folder read succeeded (ID only)")
                } else {
                    Err("No valid Graph folder response")
                }
            } else if jmap_session(&v) {
                Ok("JMAP session advertises an accessible mail account; mailbox operations not tested")
            } else {
                Err("No usable JMAP mail Session")
            }
        }
    }
}
pub fn check(
    kind: Kind,
    input: Option<&str>,
    token: Option<&str>,
) -> Result<&'static str, &'static str> {
    let url = endpoint(kind, input)?;
    if matches!(kind, Kind::Graph) && token.is_none() {
        return Err("A delegated Graph access token is required");
    }
    let client = Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|_| "Could not initialize HTTPS client")?;
    let mut request = if matches!(kind, Kind::Ews) {
        client
            .post(url)
            .header("Content-Type", "text/xml; charset=utf-8")
            .header(
                "SOAPAction",
                "\"http://schemas.microsoft.com/exchange/services/2006/messages/GetFolder\"",
            )
            .body(GET_FOLDER)
    } else {
        client.get(url).header("Accept", "application/json")
    };
    if let Some(t) = token {
        if t.is_empty()
            || t.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("Invalid bearer token input");
        }
        request = request.bearer_auth(t)
    }
    let res = request
        .send()
        .map_err(|_| "HTTPS request failed; check endpoint, trust and timeout")?;
    let status = res.status().as_u16();
    if status != 200 {
        return validate(kind, status, &[]);
    }
    let mut buf = Vec::new();
    res.take(65537)
        .read_to_end(&mut buf)
        .map_err(|_| "Incomplete HTTPS response")?;
    if buf.len() > 65536 {
        return Err("Response exceeds 64 KiB limit");
    }
    validate(kind, status, &buf)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_cleartext_or_embedded_secrets() {
        for u in [
            "http://localhost",
            "https://user:pass@example.invalid",
            "https://example.invalid/#f",
        ] {
            assert!(endpoint(Kind::Ews, Some(u)).is_err())
        }
        assert!(endpoint(Kind::Graph, Some("https://example.invalid")).is_err());
    }
    #[test]
    fn graph_requires_folder_and_success() {
        assert!(validate(Kind::Graph, 200, br#"{"id":"fixture"}"#).is_ok());
        for b in [
            br#"{"error":{},"id":"a"}"#.as_slice(),
            br#"{"id":""}"#,
            br#"{"id":1}"#,
            b"HTML",
        ] {
            assert!(validate(Kind::Graph, 200, b).is_err())
        }
        for status in [302, 401, 403, 429, 500] {
            assert!(validate(Kind::Graph, status, br#"{"id":"a"}"#).is_err())
        }
    }
    #[test]
    fn session_requires_core_mail_and_account() {
        let mut v = serde_json::json!({"apiUrl":"https://example.invalid/api","capabilities":{CORE:{},MAIL:{}},"accounts":{"fixture":{"accountCapabilities":{MAIL:{}}}}});
        assert!(jmap_session(&v));
        v["accounts"] = serde_json::json!({});
        assert!(!jmap_session(&v));
    }
}
