use std::collections::BTreeSet;

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':')
}

pub fn validate_key_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 || !id.chars().all(is_token_char) {
        return Err(format!("ERR_INVALID_KEY_ID: invalid key_id '{id}' (expected 1..=128 [A-Za-z0-9._:-])"));
    }
    Ok(())
}

pub fn validate_project_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 || !id.chars().all(is_token_char) {
        return Err(format!("ERR_INVALID_PROJECT_ID: invalid project_id '{id}'"));
    }
    Ok(())
}

pub fn validate_did_or_actor(val: &str) -> Result<(), String> {
    if val.len() < 3 || val.len() > 256 || val.trim() != val || val.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!("ERR_INVALID_DID: invalid identifier '{val}'"));
    }
    if let Some(rest) = val.strip_prefix("did:") {
        let mut parts = rest.splitn(2, ':');
        let method = parts.next().unwrap_or("");
        let specific = parts.next().unwrap_or("");
        if method.is_empty() || !method.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) || specific.is_empty() {
            return Err(format!("ERR_INVALID_DID: malformed W3C DID '{val}'"));
        }
    }
    Ok(())
}

pub fn validate_model_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 || id.trim() != id || id.chars().any(|c| c.is_control()) {
        return Err(format!("ERR_INVALID_MODEL_ID: invalid model_id '{id}'"));
    }
    Ok(())
}

pub fn validate_unique_ids<'a, I>(label: &str, ids: I) -> Result<(), String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen = BTreeSet::new();
    for id in ids {
        if id.is_empty() || id.len() > 256 || id.trim() != id || id.chars().any(|c| c.is_control()) {
            return Err(format!("ERR_INVALID_{label}_ID: invalid identifier '{id}'"));
        }
        if !seen.insert(id) {
            return Err(format!("ERR_DUPLICATE_{label}_ID: duplicate identifier '{id}'"));
        }
    }
    Ok(())
}

pub fn validate_orcid(orcid: &str) -> Result<(), String> {
    let bytes = orcid.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[9] != b'-'
        || bytes[14] != b'-'
        || !orcid.chars().enumerate().all(|(i, c)| matches!(i, 4 | 9 | 14) || c.is_ascii_digit() || (i == 18 && c == 'X'))
    {
        return Err(format!("ERR_INVALID_ORCID: invalid ORCID '{orcid}'"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identifier_validation_and_uniqueness() {
        assert!(validate_key_id("anthropic-hsm-01").is_ok());
        assert!(validate_key_id("").is_err());
        assert!(validate_key_id("bad key!").is_err());

        assert!(validate_did_or_actor("did:web:creator.example").is_ok());
        assert!(validate_did_or_actor("did:BAD:123").is_err());
        assert!(validate_did_or_actor("did:web:").is_err());

        assert!(validate_orcid("0009-0005-9482-5437").is_ok());
        assert!(validate_orcid("0009-0005-9482-543Z").is_err());

        assert!(validate_unique_ids("INGREDIENT", ["ing-1", "ing-2"]).is_ok());
        assert!(validate_unique_ids("INGREDIENT", ["ing-1", "ing-1"]).is_err());
    }
}