/// RFC 3161 TimeStampReq DER encoder & TimeStampResp validator for C2PA Generator conformance.
pub fn build_rfc3161_timestamp_req(sha256_imprint: &[u8; 32], cert_req: bool) -> Vec<u8> {
    // MessageImprint: SEQUENCE { AlgorithmIdentifier(SHA-256: 2.16.840.1.101.3.4.2.1), OCTET STRING(32) }
    let alg_id: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    ];
    let mut msg_imprint = Vec::with_capacity(51);
    msg_imprint.push(0x30);
    msg_imprint.push((alg_id.len() + 2 + 32) as u8);
    msg_imprint.extend_from_slice(&alg_id);
    msg_imprint.push(0x04);
    msg_imprint.push(0x20);
    msg_imprint.extend_from_slice(sha256_imprint);

    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&[0x02, 0x01, 0x01]); // version INTEGER 1
    body.extend_from_slice(&msg_imprint);
    if cert_req {
        body.extend_from_slice(&[0x01, 0x01, 0xff]); // certReq BOOLEAN TRUE
    }

    let mut req = Vec::with_capacity(body.len() + 2);
    req.push(0x30);
    req.push(body.len() as u8);
    req.extend_from_slice(&body);
    req
}

pub fn validate_rfc3161_resp_contains_imprint(
    der_resp: &[u8],
    expected_imprint: &[u8; 32],
) -> Result<(), &'static str> {
    if der_resp.len() < 40 || der_resp[0] != 0x30 {
        return Err("ERR_INVALID_RFC3161_DER");
    }
    if !der_resp.windows(32).any(|w| w == expected_imprint) {
        return Err("ERR_RFC3161_IMPRINT_MISMATCH");
    }
    Ok(())
}

pub fn format_sigtst_json(tsa_url: &str, imprint_hex: &str, tst_token_b64: &str) -> String {
    format!(
        r#"{{"sigTst":{{"tsa_url":"{}","imprint_sha256":"{}","tst_tokens_b64":["{}"]}}}}"#,
        tsa_url, imprint_hex, tst_token_b64
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc3161_req_der_and_imprint_validation() {
        let digest = [0x42u8; 32];
        let req = build_rfc3161_timestamp_req(&digest, true);
        assert_eq!(req[0], 0x30);
        assert!(req.ends_with(&[0x01, 0x01, 0xff]));
        assert!(validate_rfc3161_resp_contains_imprint(&req, &digest).is_ok());
        assert_eq!(
            validate_rfc3161_resp_contains_imprint(&req, &[0x99u8; 32]),
            Err("ERR_RFC3161_IMPRINT_MISMATCH")
        );
    }
}
