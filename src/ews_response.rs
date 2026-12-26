//! Strict validation of a read-only EWS GetFolder response; no network or credentials.
const S: &str = "http://schemas.xmlsoap.org/soap/envelope/";
const M: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";
const T: &str = "http://schemas.microsoft.com/exchange/services/2006/types";
fn sole<'a, 'b>(
    p: roxmltree::Node<'a, 'b>,
    ns: &str,
    name: &str,
) -> Option<roxmltree::Node<'a, 'b>> {
    let mut children = p.children().filter(|n| n.is_element());
    let n = children.next()?;
    (children.next().is_none() && n.has_tag_name((ns, name))).then_some(n)
}
/// Requires a complete response (not a log snippet), HTTP 200, no SOAP fault, and an actual folder identity.
pub fn successful_folder_read(status: u16, body: &str) -> bool {
    if status != 200 || body.len() > 65536 {
        return false;
    }
    let Ok(doc) = roxmltree::Document::parse(body) else {
        return false;
    };
    let env = doc.root_element();
    if !env.has_tag_name((S, "Envelope")) {
        return false;
    }
    let mut elems = env.children().filter(|n| n.is_element());
    let Some(first) = elems.next() else {
        return false;
    };
    let b = if first.has_tag_name((S, "Header")) {
        elems.next()
    } else {
        Some(first)
    };
    let Some(b) = b else { return false };
    if !b.has_tag_name((S, "Body")) || elems.next().is_some() {
        return false;
    }
    let Some(msg) = sole(b, M, "GetFolderResponse")
        .and_then(|n| sole(n, M, "ResponseMessages"))
        .and_then(|n| sole(n, M, "GetFolderResponseMessage"))
    else {
        return false;
    };
    if msg.attribute("ResponseClass") != Some("Success") {
        return false;
    }
    let mut codes = msg
        .children()
        .filter(|n| n.has_tag_name((M, "ResponseCode")));
    let Some(code) = codes.next() else {
        return false;
    };
    if codes.next().is_some()
        || code.children().any(|n| n.is_element())
        || code.text() != Some("NoError")
    {
        return false;
    }
    let mut folders = msg.children().filter(|n| n.has_tag_name((M, "Folders")));
    let Some(f) = folders.next().and_then(|n| sole(n, T, "Folder")) else {
        return false;
    };
    if folders.next().is_some() {
        return false;
    }
    let mut identities = f.children().filter(|n| n.has_tag_name((T, "FolderId")));
    let Some(identity) = identities.next() else {
        return false;
    };
    identities.next().is_none()
        && !identity.children().any(|n| n.is_element())
        && identity
            .attribute("Id")
            .is_some_and(|id| !id.trim().is_empty())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn good() -> String {
        format!(
            r#"<s:Envelope xmlns:s="{S}" xmlns:m="{M}" xmlns:t="{T}"><s:Body><m:GetFolderResponse><m:ResponseMessages><m:GetFolderResponseMessage ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:Folders><t:Folder><t:FolderId Id="synthetic"/></t:Folder></m:Folders></m:GetFolderResponseMessage></m:ResponseMessages></m:GetFolderResponse></s:Body></s:Envelope>"#
        )
    }
    #[test]
    fn read_only_success() {
        assert!(successful_folder_read(200, &good()));
    }
    #[test]
    fn non_200() {
        for s in [204, 302, 401, 403, 500] {
            assert!(!successful_folder_read(s, &good()));
        }
    }
    #[test]
    fn malformed_or_wrong_operation() {
        for s in [
            "Response",
            &good()[..100],
            &good().replace("GetFolderResponse", "FindFolderResponse"),
            &good().replace(M, "urn:untrusted"),
            "<html>Response</html>",
        ] {
            assert!(!successful_folder_read(200, s));
        }
    }
    #[test]
    fn ambiguous_or_nested_folder_evidence_is_not_success() {
        for s in [
            good().replace("NoError", "NoError<t:Unexpected/>"),
            good().replace(
                r#"<t:FolderId Id="synthetic"/>"#,
                r#"<t:FolderId Id="synthetic"/><t:FolderId Id="another"/>"#,
            ),
            good().replace(
                r#"<t:FolderId Id="synthetic"/>"#,
                r#"<t:FolderId Id="synthetic"><t:Unexpected/></t:FolderId>"#,
            ),
        ] {
            assert!(!successful_folder_read(200, &s));
        }
    }

    #[test]
    fn fault_and_denial() {
        for s in [
            good().replace("NoError", "ErrorAccessDenied"),
            good().replace("Success", "Error"),
            good().replace("m:GetFolderResponse>", "s:Fault>"),
            good().replace("Id=\"synthetic\"", "Id=\"\""),
            good().replace(
                "</m:ResponseCode>",
                "</m:ResponseCode><m:ResponseCode>Error</m:ResponseCode>",
            ),
        ] {
            assert!(!successful_folder_read(200, &s));
        }
    }
}
