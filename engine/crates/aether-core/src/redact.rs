/// 从日志和状态输出中去掉常见敏感片段。
pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    for key in ["password", "passwd", "token", "secret", "authorization"] {
        out = redact_key(&out, key);
    }
    redact_userinfo(&out)
}

fn redact_key(input: &str, key: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut result = String::with_capacity(input.len());
    let mut idx = 0;
    while let Some(found) = lower[idx..].find(key) {
        let start = idx + found;
        result.push_str(&input[idx..start]);
        result.push_str(&input[start..start + key.len()]);
        let rest = &input[start + key.len()..];
        let sep_len = rest
            .chars()
            .take_while(|c| *c == '=' || *c == ':' || c.is_whitespace() || *c == '"')
            .map(char::len_utf8)
            .sum::<usize>();
        result.push_str(&rest[..sep_len]);
        let value = &rest[sep_len..];
        let value_len = value
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '"' && *c != ',' && *c != '&')
            .map(char::len_utf8)
            .sum::<usize>();
        if value_len > 0 {
            result.push_str("***");
        }
        idx = start + key.len() + sep_len + value_len;
    }
    result.push_str(&input[idx..]);
    result
}

fn redact_userinfo(input: &str) -> String {
    let Some(scheme) = input.find("://") else {
        return input.to_string();
    };
    let after = scheme + 3;
    let rest = &input[after..];
    let Some(at) = rest.find('@') else {
        return input.to_string();
    };
    let host_end = rest[at + 1..]
        .find(|c: char| c == '/' || c == '?' || c.is_whitespace())
        .map(|n| at + 1 + n)
        .unwrap_or(rest.len());
    if rest[..at].contains(':') || !rest[..at].is_empty() {
        format!("{}***@{}{}", &input[..after], &rest[at + 1..host_end], &rest[host_end..])
    } else {
        input.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_password_and_userinfo() {
        let text = redact("password=hunter2 token:abc https://alice:pw@example.com/x");
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("abc"));
        assert!(!text.contains("alice:pw"));
        assert!(text.contains("example.com"));
    }
}
