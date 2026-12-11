use crate::c2pa::C2paManifest;
use p256::ecdsa::{signature::Signer, signature::Verifier, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

pub const UUID_C2PA_STORE: [u8; 16] = [
    0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_C2PA_ASSERTION_STORE: [u8; 16] = [
    0x63, 0x32, 0x61, 0x73, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_C2PA_CLAIM: [u8; 16] = [
    0x63, 0x32, 0x63, 0x6c, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_C2PA_SIGNATURE: [u8; 16] = [
    0x63, 0x32, 0x63, 0x73, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_CBOR_CONTENT: [u8; 16] = [
    0x63, 0x62, 0x6f, 0x72, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

#[derive(Debug, Clone)]
pub struct VerifiedJumbfManifest {
    pub claim_generator: String,
    pub spec_version: String,
    pub assertions_verified: usize,
    pub asset_hash_hex: Option<String>,
    pub signature_valid: bool,
    pub trust_anchor_matched: bool,
}

fn cbor_uint(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | (n as u8));
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}
fn cbor_nint(v: i64, out: &mut Vec<u8>) {
    if v >= 0 {
        cbor_uint(0, v as u64, out);
    } else {
        cbor_uint(1, (-1 - v) as u64, out);
    }
}
fn cbor_bytes(b: &[u8], out: &mut Vec<u8>) {
    cbor_uint(2, b.len() as u64, out);
    out.extend_from_slice(b);
}
fn cbor_text(s: &str, out: &mut Vec<u8>) {
    cbor_uint(3, s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let len = content.len();
    if len < 128 {
        v.push(len as u8);
    } else if len <= 0xff {
        v.push(0x81);
        v.push(len as u8);
    } else {
        v.push(0x82);
        v.extend_from_slice(&(len as u16).to_be_bytes());
    }
    v.extend_from_slice(content);
    v
}
fn der_int(bytes: &[u8]) -> Vec<u8> {
    let mut b = bytes.to_vec();
    while b.len() > 1 && b[0] == 0 {
        b.remove(0);
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    der_tlv(0x02, &b)
}

pub fn build_self_signed_p256_x509_der(sk: &SigningKey) -> Vec<u8> {
    let pub_pts = sk.verifying_key().to_encoded_point(false);
    let ver = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let ser = der_tlv(0x02, &[0x01, 0x53, 0x4d]);
    let alg = der_tlv(
        0x30,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    );
    let rdn = der_tlv(
        0x31,
        &der_tlv(
            0x30,
            &[
                &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 21][..],
                b"SuiteMark C2PA Signer",
            ]
            .concat(),
        ),
    );
    let name = der_tlv(0x30, &rdn);
    let val = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"260101000000Z"),
            der_tlv(0x17, b"360101000000Z"),
        ]
        .concat(),
    );
    let spki_alg = der_tlv(
        0x30,
        &[
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
            0xce, 0x3d, 0x03, 0x01, 0x07,
        ],
    );
    let spki = der_tlv(
        0x30,
        &[
            spki_alg,
            der_tlv(0x03, &[&[0x00][..], pub_pts.as_bytes()].concat()),
        ]
        .concat(),
    );
    let bc_ext = der_tlv(
        0x30,
        &[&[
            0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
        ][..]]
        .concat(),
    );
    let ku_ext = der_tlv(
        0x30,
        &[&[
            0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
        ][..]]
        .concat(),
    );
    let eku_ext = der_tlv(
        0x30,
        &[&[
            0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0a, 0x30, 0x08, 0x06, 0x06, 0x2b, 0x06, 0x01,
            0x05, 0x05, 0x07,
        ][..]]
        .concat(),
    );
    let exts = der_tlv(0xa3, &der_tlv(0x30, &[bc_ext, ku_ext, eku_ext].concat()));
    let tbs = der_tlv(
        0x30,
        &[ver, ser, alg.clone(), name.clone(), val, name, spki, exts].concat(),
    );
    let sig: Signature = sk.sign(&tbs);
    let raw = sig.to_bytes();
    let dsig = der_tlv(0x30, &[der_int(&raw[..32]), der_int(&raw[32..])].concat());
    der_tlv(
        0x30,
        &[tbs, alg, der_tlv(0x03, &[&[0x00][..], &dsig[..]].concat())].concat(),
    )
}

fn jumbf_box(t: &[u8; 4], p: &[u8]) -> Vec<u8> {
    let mut o = ((8 + p.len()) as u32).to_be_bytes().to_vec();
    o.extend_from_slice(t);
    o.extend_from_slice(p);
    o
}
fn jumbf_superbox(uuid: &[u8; 16], label: &str, kids: &[Vec<u8>]) -> Vec<u8> {
    let mut d = uuid.to_vec();
    d.push(0x03);
    d.extend_from_slice(label.as_bytes());
    d.push(0x00);
    let mut b = jumbf_box(b"jumd", &d);
    for k in kids {
        b.extend_from_slice(k);
    }
    jumbf_box(b"jumb", &b)
}
type JumbfBox = ([u8; 4], Vec<u8>);
type JumbfSuperbox = ([u8; 16], String, Vec<JumbfBox>);
fn parse_boxes(mut d: &[u8]) -> Result<Vec<JumbfBox>, String> {
    let mut o = Vec::new();
    while !d.is_empty() {
        if d.len() < 8 {
            return Err("truncated JUMBF header".into());
        }
        let len = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize;
        if len < 8 || len > d.len() {
            return Err("invalid JUMBF length".into());
        }
        let mut t = [0u8; 4];
        t.copy_from_slice(&d[4..8]);
        o.push((t, d[8..len].to_vec()));
        d = &d[len..];
    }
    Ok(o)
}
fn parse_superbox(p: &[u8]) -> Result<JumbfSuperbox, String> {
    let k = parse_boxes(p)?;
    let (ft, fp) = k.first().ok_or("empty superbox")?;
    if ft != b"jumd" || fp.len() < 18 {
        return Err("missing jumd".into());
    }
    let mut u = [0u8; 16];
    u.copy_from_slice(&fp[0..16]);
    let lb = &fp[17..];
    let nul = lb.iter().position(|&b| b == 0).unwrap_or(lb.len());
    Ok((
        u,
        String::from_utf8_lossy(&lb[..nul]).to_string(),
        k[1..].to_vec(),
    ))
}
fn extract_x509_p256(der: &[u8]) -> Option<VerifyingKey> {
    let oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let pos = der.windows(oid.len()).position(|w| w == oid)?;
    let r = &der[pos + oid.len()..];
    if r.len() >= 68 && r[0] == 0x03 && r[1] == 0x42 && r[2] == 0x00 && r[3] == 0x04 {
        VerifyingKey::from_sec1_bytes(&r[3..68]).ok()
    } else {
        None
    }
}
fn build_cose_sign1(sk: &SigningKey, claim: &[u8], x5c: &[u8]) -> Vec<u8> {
    let mut prot = Vec::new();
    cbor_uint(5, 1, &mut prot);
    cbor_nint(1, &mut prot);
    cbor_nint(-7, &mut prot);
    let mut unprot = Vec::new();
    cbor_uint(5, 1, &mut unprot);
    cbor_uint(0, 33, &mut unprot);
    cbor_uint(4, 1, &mut unprot);
    cbor_bytes(x5c, &mut unprot);
    let mut ss = Vec::new();
    cbor_uint(4, 4, &mut ss);
    cbor_text("Signature1", &mut ss);
    cbor_bytes(&prot, &mut ss);
    cbor_bytes(&[], &mut ss);
    cbor_bytes(claim, &mut ss);
    let sig: Signature = sk.sign(&ss);
    let mut c = vec![0xd2, 0x84];
    cbor_bytes(&prot, &mut c);
    c.extend_from_slice(&unprot);
    cbor_bytes(claim, &mut c);
    cbor_bytes(&sig.to_bytes(), &mut c);
    c
}
pub fn encode_c2pa_v2_jumbf_with_cert(
    m: &C2paManifest,
    sk: &SigningKey,
    asset: Option<&[u8]>,
    cert_der: Option<&[u8]>,
) -> Vec<u8> {
    let mut a_act = Vec::new();
    cbor_uint(5, 1, &mut a_act);
    cbor_text("actions", &mut a_act);
    cbor_uint(4, 1, &mut a_act);
    cbor_uint(5, 1, &mut a_act);
    cbor_text("action", &mut a_act);
    cbor_text("c2pa.created", &mut a_act);
    let b_act = jumbf_superbox(
        &UUID_CBOR_CONTENT,
        "c2pa.actions.v2",
        &[jumbf_box(b"cbor", &a_act)],
    );
    let ash = asset
        .map(|b| Sha256::digest(b).to_vec())
        .unwrap_or_else(|| vec![0u8; 32]);
    let mut a_hd = Vec::new();
    cbor_uint(5, 4, &mut a_hd);
    cbor_text("alg", &mut a_hd);
    cbor_text("sha256", &mut a_hd);
    cbor_text("exclusions", &mut a_hd);
    cbor_uint(4, 0, &mut a_hd);
    cbor_text("hash", &mut a_hd);
    cbor_bytes(&ash, &mut a_hd);
    cbor_text("name", &mut a_hd);
    cbor_text("jumbf manifest", &mut a_hd);
    let b_hd = jumbf_superbox(
        &UUID_CBOR_CONTENT,
        "c2pa.hash.data",
        &[jumbf_box(b"cbor", &a_hd)],
    );
    let aj = serde_json::to_vec(&m.assertion).unwrap_or_default();
    let mut a_sm = Vec::new();
    cbor_bytes(&aj, &mut a_sm);
    let b_sm = jumbf_superbox(
        &UUID_CBOR_CONTENT,
        "org.suitemark.code.provenance",
        &[jumbf_box(b"cbor", &a_sm)],
    );
    let mut a_tdm = Vec::new();
    cbor_uint(5, 1, &mut a_tdm);
    cbor_text("entries", &mut a_tdm);
    cbor_uint(5, 1, &mut a_tdm);
    cbor_text("c2pa.ai_generative_training", &mut a_tdm);
    cbor_uint(5, 1, &mut a_tdm);
    cbor_text("use", &mut a_tdm);
    cbor_text("notAllowed", &mut a_tdm);
    let b_tdm = jumbf_superbox(
        &UUID_CBOR_CONTENT,
        "c2pa.training-mining",
        &[jumbf_box(b"cbor", &a_tdm)],
    );
    let astore = jumbf_superbox(
        &UUID_C2PA_ASSERTION_STORE,
        "c2pa.assertions",
        &[b_act, b_hd, b_sm, b_tdm],
    );
    let m_urn = "urn:c2pa:550e8400-e29b-41d4-a716-446655440000";
    let mut cl = Vec::new();
    cbor_uint(5, 7, &mut cl);
    cbor_text("alg", &mut cl);
    cbor_text("sha256", &mut cl);
    cbor_text("claim_generator_info", &mut cl);
    cbor_uint(5, 2, &mut cl);
    cbor_text("name", &mut cl);
    cbor_text("SuiteMark_Generator_c2pa-mark", &mut cl);
    cbor_text("version", &mut cl);
    cbor_text("0.3.3", &mut cl);
    cbor_text("claim_version", &mut cl);
    cbor_uint(0, 2, &mut cl);
    cbor_text("created_assertions", &mut cl);
    cbor_uint(4, 3, &mut cl);
    for (lbl, raw) in [
        ("c2pa.actions.v2", &a_act),
        ("c2pa.hash.data", &a_hd),
        ("org.suitemark.code.provenance", &a_sm),
    ] {
        cbor_uint(5, 2, &mut cl);
        cbor_text("hash", &mut cl);
        cbor_bytes(&Sha256::digest(raw), &mut cl);
        cbor_text("url", &mut cl);
        cbor_text(&format!("self#jumbf=c2pa.assertions/{lbl}"), &mut cl);
    }
    cbor_text("gathered_assertions", &mut cl);
    cbor_uint(4, 1, &mut cl);
    cbor_uint(5, 2, &mut cl);
    cbor_text("hash", &mut cl);
    cbor_bytes(&Sha256::digest(&a_tdm), &mut cl);
    cbor_text("url", &mut cl);
    cbor_text("self#jumbf=c2pa.assertions/c2pa.training-mining", &mut cl);
    cbor_text("instanceID", &mut cl);
    cbor_text("xmp.iid:550e8400-e29b-41d4-a716-446655440000", &mut cl);
    cbor_text("signature", &mut cl);
    cbor_text(&format!("self#jumbf=/c2pa/{m_urn}/c2pa.signature"), &mut cl);
    let cbox = jumbf_superbox(
        &UUID_C2PA_CLAIM,
        "c2pa.claim.v2",
        &[jumbf_box(b"cbor", &cl)],
    );
    let x5c = cert_der
        .map(|c| c.to_vec())
        .unwrap_or_else(|| build_self_signed_p256_x509_der(sk));
    let cose = build_cose_sign1(sk, &cl, &x5c);
    let sbox = jumbf_superbox(
        &UUID_C2PA_SIGNATURE,
        "c2pa.signature",
        &[jumbf_box(b"cose", &cose)],
    );
    let mbox = jumbf_superbox(&UUID_C2PA_STORE, m_urn, &[astore, cbox, sbox]);
    jumbf_superbox(&UUID_C2PA_STORE, "c2pa", &[mbox])
}
pub fn encode_c2pa_v2_jumbf(m: &C2paManifest, sk: &SigningKey, asset: Option<&[u8]>) -> Vec<u8> {
    encode_c2pa_v2_jumbf_with_cert(m, sk, asset, None)
}
fn fail(stage: &str, code: &str, msg: &str) -> String {
    crate::log::log_error(stage, code, msg);
    format!("[{code}] {msg}")
}
pub fn verify_c2pa_v2_jumbf(
    jb: &[u8],
    exp_pk: Option<&[u8]>,
    asset: Option<&[u8]>,
) -> Result<VerifiedJumbfManifest, String> {
    let top = parse_boxes(jb).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
    let (_, p0) = top
        .first()
        .ok_or_else(|| fail("JUMBF_PARSE", "manifest.inaccessible", "no jumb box"))?;
    let (su, sl, skids) =
        parse_superbox(p0).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
    if su != UUID_C2PA_STORE || sl != "c2pa" {
        return Err(fail(
            "JUMBF_PARSE",
            "manifest.inaccessible",
            "invalid c2pa store",
        ));
    }
    let (_, mp) = skids
        .first()
        .ok_or_else(|| fail("JUMBF_PARSE", "manifest.inaccessible", "no manifest box"))?;
    let (mu, _, mkids) =
        parse_superbox(mp).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
    if mu != UUID_C2PA_STORE {
        return Err(fail(
            "JUMBF_PARSE",
            "manifest.inaccessible",
            "invalid manifest uuid",
        ));
    }
    let (mut claim, mut cose, mut assertions) = (None, None, Vec::new());
    for (bt, bp) in &mkids {
        if bt != b"jumb" {
            continue;
        }
        let (cu, cl, ck) =
            parse_superbox(bp).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
        if cu == UUID_C2PA_ASSERTION_STORE && cl == "c2pa.assertions" {
            for (_, ap) in &ck {
                let (_, al, ak) = parse_superbox(ap)
                    .map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
                if let Some((_, rc)) = ak.first() {
                    assertions.push((al, rc.clone()));
                }
            }
        } else if cu == UUID_C2PA_CLAIM && (cl == "c2pa.claim.v2" || cl == "c2pa.claim") {
            if let Some((_, cp)) = ck.first() {
                claim = Some(cp.clone());
            }
        } else if cu == UUID_C2PA_SIGNATURE && cl == "c2pa.signature" {
            if let Some((_, sp)) = ck.first() {
                cose = Some(sp.clone());
            }
        }
    }
    let claim = claim.ok_or_else(|| {
        fail(
            "CBOR_CLAIM",
            "manifest.inaccessible",
            "missing c2pa.claim.v2",
        )
    })?;
    let cose = cose.ok_or_else(|| {
        fail(
            "COSE_SIG",
            "manifest.inaccessible",
            "missing c2pa.signature",
        )
    })?;
    if assertions.is_empty() {
        return Err(fail(
            "ASSERTIONS",
            "manifest.inaccessible",
            "empty c2pa.assertions store",
        ));
    }
    for (al, rc) in &assertions {
        let ah = Sha256::digest(rc);
        if !claim.windows(32).any(|w| w == &ah[..]) {
            return Err(fail(
                "ASSERTION_HASH",
                "assertion.hashedURI.mismatch",
                &format!("assertion '{al}' hash mismatch against claim"),
            ));
        }
    }
    if let Some(a) = asset {
        let act = Sha256::digest(a);
        if !jb.windows(32).any(|w| w == &act[..]) {
            return Err(fail(
                "ASSET_HASH",
                "assertion.dataHash.mismatch",
                "asset SHA-256 hash mismatch",
            ));
        }
    }
    if cose.len() < 80 || cose[0] != 0xd2 || cose[1] != 0x84 {
        return Err(fail(
            "COSE_SIG",
            "signingCredential.invalid",
            "invalid COSE_Sign1 envelope",
        ));
    }
    let sig = Signature::from_slice(&cose[cose.len() - 64..]).map_err(|_| {
        fail(
            "COSE_SIG",
            "claimSignature.mismatch",
            "malformed ECDSA signature",
        )
    })?;
    let x5c_vk = extract_x509_p256(&cose);
    let vk = if let Some(pk) = exp_pk {
        let trusted = VerifyingKey::from_sec1_bytes(pk).map_err(|_| {
            fail(
                "X509_TRUST",
                "signingCredential.invalid",
                "invalid public key",
            )
        })?;
        if let Some(cvk) = x5c_vk {
            if cvk != trusted {
                return Err(fail(
                    "X509_TRUST",
                    "signingCredential.untrusted",
                    "x5c certificate key does not match trust anchor",
                ));
            }
        }
        trusted
    } else {
        x5c_vk.ok_or_else(|| {
            fail(
                "X509_CERT",
                "signingCredential.invalid",
                "missing x5c P-256 key",
            )
        })?
    };
    let mut prot = Vec::new();
    cbor_uint(5, 1, &mut prot);
    cbor_nint(1, &mut prot);
    cbor_nint(-7, &mut prot);
    let mut ss = Vec::new();
    cbor_uint(4, 4, &mut ss);
    cbor_text("Signature1", &mut ss);
    cbor_bytes(&prot, &mut ss);
    cbor_bytes(&[], &mut ss);
    cbor_bytes(&claim, &mut ss);
    vk.verify(&ss, &sig).map_err(|_| {
        fail(
            "COSE_ES256",
            "claimSignature.mismatch",
            "ES256 signature verification failed",
        )
    })?;
    crate::log::log_info(
        "VERIFY_OK",
        "claimSignature.validated",
        "C2PA v2.2 JUMBF manifest verified",
    );
    let gen = if String::from_utf8_lossy(&claim).contains("SuiteMark") {
        "SuiteMark_Generator_c2pa-mark/0.3.3"
    } else {
        "Generic C2PA v2.x Signer"
    };
    Ok(VerifiedJumbfManifest {
        claim_generator: gen.into(),
        spec_version: "2.2".into(),
        assertions_verified: assertions.len(),
        asset_hash_hex: asset.map(|b| hex::encode(Sha256::digest(b))),
        signature_valid: true,
        trust_anchor_matched: exp_pk.is_some(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_generic_suitemark_and_negative_c2pa_vectors() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let other_pk = SigningKey::from_slice(&[9u8; 32])
            .unwrap()
            .verifying_key()
            .to_encoded_point(false);
        let m = C2paManifest {
            claim_generator: "SuiteMark_Generator_c2pa-mark/0.3.3".into(),
            assertion: crate::c2pa::CodeProvenanceAssertion {
                project_id: "550e8400-e29b-41d4-a716-446655440000".into(),
                human_initiator_did: "did:web:suitemark.org".into(),
                model_id: "claude-sonnet-4-6".into(),
                model_version: "latest".into(),
                timestamp_utc: "2026-12-10T00:00:00Z".into(),
                generation_seed: None,
                compute_cost_micros: 0,
                ai_generated_lines: 25,
                total_committed_lines: 100,
                commit_sha: "abc123".into(),
                parent_claim_sha256: None,
                tree_sha256: None,
                training_mining_policy: Some("notAllowed".into()),
            },
            signature: None,
        };
        let jb = encode_c2pa_v2_jumbf(&m, &sk, Some(b"asset-bytes"));
        assert!(
            verify_c2pa_v2_jumbf(&jb, None, Some(b"asset-bytes"))
                .unwrap()
                .signature_valid
        );
        assert!(verify_c2pa_v2_jumbf(&jb[..40], None, None)
            .unwrap_err()
            .contains("manifest.inaccessible"));
        assert!(verify_c2pa_v2_jumbf(&jb, None, Some(b"wrong-bytes"))
            .unwrap_err()
            .contains("assertion.dataHash.mismatch"));
        assert!(verify_c2pa_v2_jumbf(&jb, Some(other_pk.as_bytes()), None)
            .unwrap_err()
            .contains("signingCredential.untrusted"));
        let mut bad_sig = jb.clone();
        let last = bad_sig.len() - 1;
        bad_sig[last] ^= 0xff;
        assert!(verify_c2pa_v2_jumbf(&bad_sig, None, None)
            .unwrap_err()
            .contains("claimSignature.mismatch"));
        let act = b"\xa1gactions\x81\xa1factionlc2pa.created";
        let astore = jumbf_superbox(
            &UUID_C2PA_ASSERTION_STORE,
            "c2pa.assertions",
            &[jumbf_superbox(
                &UUID_CBOR_CONTENT,
                "c2pa.actions.v2",
                &[jumbf_box(b"cbor", act)],
            )],
        );
        let mut cl = Vec::new();
        cbor_uint(5, 1, &mut cl);
        cbor_text("hash", &mut cl);
        cbor_bytes(&Sha256::digest(act), &mut cl);
        let cbox = jumbf_superbox(
            &UUID_C2PA_CLAIM,
            "c2pa.claim.v2",
            &[jumbf_box(b"cbor", &cl)],
        );
        let sbox = jumbf_superbox(
            &UUID_C2PA_SIGNATURE,
            "c2pa.signature",
            &[jumbf_box(
                b"cose",
                &build_cose_sign1(&sk, &cl, &build_self_signed_p256_x509_der(&sk)),
            )],
        );
        let gen_jb = jumbf_superbox(
            &UUID_C2PA_STORE,
            "c2pa",
            &[jumbf_superbox(
                &UUID_C2PA_STORE,
                "urn:c2pa:generic",
                &[astore, cbox, sbox],
            )],
        );
        assert!(
            verify_c2pa_v2_jumbf(&gen_jb, None, None)
                .unwrap()
                .signature_valid
        );
    }
}
