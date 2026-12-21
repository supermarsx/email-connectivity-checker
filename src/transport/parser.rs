#[derive(Debug, Clone)]
pub struct HeaderField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct ParsedHeaders {
    pub headers: Vec<HeaderField>,
}

impl ParsedHeaders {
    pub fn value(&self, key: &str) -> Option<String> {
        let needle = key.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|h| h.name.to_ascii_lowercase() == needle)
            .map(|v| v.value.clone())
    }
}

pub fn parse_headers(raw: &str) -> ParsedHeaders {
    let mut headers: Vec<HeaderField> = Vec::new();
    let mut last_key: Option<usize> = None;

    for raw_line in raw.split("\r\n") {
        if raw_line.is_empty() {
            break;
        }

        let mut line = raw_line.to_string();
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = last_key.as_mut().and_then(|idx| headers.get_mut(*idx)) {
                last.value.push(' ');
                last.value.push_str(line.trim());
            }
            continue;
        }

        if let Some(pos) = line.find(':') {
            let name = line[..pos].trim().to_string();
            let value = line[pos + 1..].trim().to_string();
            headers.push(HeaderField { name, value });
            last_key = Some(headers.len().saturating_sub(1));
            continue;
        }

        if let Some(idx) = last_key {
            if let Some(last) = headers.get_mut(idx) {
                if !line.is_empty() {
                    last.value.push(' ');
                    last.value.push_str(line.trim());
                }
            }
            continue;
        }
    }

    ParsedHeaders { headers }
}

