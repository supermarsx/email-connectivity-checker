use std::fmt;

use base64::{engine::general_purpose, Engine};

#[derive(Debug, Clone)]
pub enum AuthMechanism {
    Basic,
    Oauth2,
    Ntlm,
    Unknown(String),
}

#[derive(Clone)]
pub struct BasicCredentials {
    pub username: String,
    pub password: String,
}

#[derive(Clone)]
pub struct OAuthToken {
    pub access_token: String,
    pub token_type: String,
    pub expires_in_seconds: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct OidcTokenRequest {
    pub tenant: String,
    pub client_id: String,
    pub scope: Vec<String>,
}

impl OidcTokenRequest {
    pub fn as_authority(&self) -> String {
        format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            self.tenant
        )
    }

    pub fn default_scope(&self) -> String {
        if self.scope.is_empty() {
            "https://graph.microsoft.com/.default".to_string()
        } else {
            self.scope.join(" ")
        }
    }
}

#[derive(Clone)]
pub struct AuthRequest {
    pub mechanism: AuthMechanism,
    pub command: String,
}

impl AuthRequest {
    pub fn basic(user: &str, pass: &str) -> Self {
        let payload = format!(
            "AUTH LOGIN\r\nUSER {}\r\nPASS {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(user),
            base64::engine::general_purpose::STANDARD.encode(pass)
        );
        Self {
            mechanism: AuthMechanism::Basic,
            command: payload,
        }
    }

    pub fn oauth2(user: &str, token: &OAuthToken) -> Self {
        let tokenized = format!(
            "user={}\x01auth=Bearer {}\x01\x01",
            user, token.access_token
        );
        let encoded = general_purpose::STANDARD.encode(tokenized.as_bytes());
        Self {
            mechanism: AuthMechanism::Oauth2,
            command: format!("AUTH XOAUTH2 {}\r\n", encoded),
        }
    }

    pub fn ntlm_negotiate() -> Self {
        Self {
            mechanism: AuthMechanism::Ntlm,
            command: "AUTH NTLM\r\n".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NtlmHandshake {
    pub username: String,
    pub domain: Option<String>,
    pub workstation: Option<String>,
}

impl NtlmHandshake {
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            domain: None,
            workstation: None,
        }
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    pub fn with_workstation(mut self, workstation: impl Into<String>) -> Self {
        self.workstation = Some(workstation.into());
        self
    }

    pub fn request_token(&self) -> AuthRequest {
        let mut cmd = String::from("AUTH NTLM ");
        cmd.push_str(&general_purpose::STANDARD.encode(self.username.as_bytes()));
        cmd.push_str("\r\n");
        AuthRequest {
            mechanism: AuthMechanism::Ntlm,
            command: cmd,
        }
    }
}

impl fmt::Debug for BasicCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("BasicCredentials([redacted])")
    }
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OAuthToken([redacted])")
    }
}

impl fmt::Debug for AuthRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthRequest([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_expose_raw_or_encoded_credentials() {
        let credentials = BasicCredentials {
            username: "fixture-user".into(),
            password: "fixture-secret".into(),
        };
        let token = OAuthToken {
            access_token: "fixture-bearer".into(),
            token_type: "Bearer".into(),
            expires_in_seconds: None,
        };
        let basic = AuthRequest::basic(&credentials.username, &credentials.password);
        let oauth = AuthRequest::oauth2(&credentials.username, &token);
        let debug = format!("{credentials:?} {token:#?} {basic:?} {oauth:#?}");
        assert_eq!(debug.matches("[redacted]").count(), 4);
        for value in [
            credentials.username.as_str(),
            credentials.password.as_str(),
            token.access_token.as_str(),
            basic.command.trim(),
            oauth.command.trim(),
        ] {
            assert!(!debug.contains(value));
        }
    }
}
