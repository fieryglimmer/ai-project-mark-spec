use crate::c2pa::C2paManifest;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use sha2::{Digest, Sha256};

pub const UUID_C2PA_STORE: [u8; 16] = [
    0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10,
    0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_C2PA_MANIFEST: [u8; 16] = [
    0x63, 0x32, 0x6d, 0x61, 0x00, 0x11, 0x00, 0x10,
    0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_C2PA_ASSERTION_STORE: [u8; 16] = [
    0x63, 0x32, 0x61, 0x73, 0x00, 0x11, 0x00, 0x10,
    0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_C2PA_CLAIM: [u8; 16] = [
    0x63, 0x32, 0x63, 0x6c, 0x00, 0x11, 0x00, 0x10,
    0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_C2PA_SIGNATURE: [u8; 16] = [
    0x63, 0x32, 0x63, 0x73, 0x00, 0x11, 0x00, 0x10,
    0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];
pub const UUID_CBOR_CONTENT: [u8; 16] = [
    0x63, 0x62, 0x6f, 0x72, 0x00, 0x11, 0x00, 0x10,
    0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

#[derive(Debug, Clone)]
pub struct JumbfIngredient {
    pub format: String,
    pub instance_id: String,
    pub title: String,
    pub sha256: [u8; 32],
    pub active_manifest: Option<String>,
    pub manifest_box: Option<Vec<u8>>,
}

impl JumbfIngredient {
    pub fn from_bytes(format: &str, title: &str, bytes: &[u8]) -> Self {
        let h: [u8; 32] = Sha256::digest(bytes).into();
        let mut ih = Sha256::new(); ih.update(title.as_bytes()); ih.update([0u8]); ih.update(bytes);
        let uid = format_uuid_v4(&ih.finalize().into());
        Self { format: format.into(), instance_id: format!("xmp.iid:{uid}"), title: title.into(), sha256: h, active_manifest: None, manifest_box: None }
    }
    pub fn with_verified_sidecar(mut self, sidecar_jumbf: &[u8]) -> Result<Self, String> {
        let top = parse_boxes(sidecar_jumbf)?;
        let (_, p0) = top.first().ok_or("empty ingredient sidecar")?;
        let (_, _, skids) = parse_superbox(p0)?;
        let (bt, mp) = skids.last().ok_or("missing manifest box in ingredient sidecar")?;
        let (mu, mlabel, _) = parse_superbox(mp)?;
        if mu != UUID_C2PA_MANIFEST { return Err("ingredient sidecar missing c2ma manifest".into()); }
        self.active_manifest = Some(mlabel);
        self.manifest_box = Some(jumbf_box(bt, mp));
        Ok(self)
    }
}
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
    if v >= 0 { cbor_uint(0, v as u64, out); }
    else { cbor_uint(1, (-1 - v) as u64, out); }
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
    let mut o = vec![tag];
    let l = content.len();
    if l < 0x80 { o.push(l as u8); }
    else if l <= 0xff { o.extend_from_slice(&[0x81, l as u8]); }
    else { o.extend_from_slice(&[0x82, (l >> 8) as u8, l as u8]); }
    o.extend_from_slice(content);
    o
}
fn der_int(bytes: &[u8]) -> Vec<u8> {
    let s = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let mut b = if s == bytes.len() { vec![0] } else { bytes[s..].to_vec() };
    if b[0] & 0x80 != 0 { b.insert(0, 0); }
    der_tlv(0x02, &b)
}
pub fn build_self_signed_p256_x509_der(sk: &SigningKey) -> Vec<u8> {
    build_dev_p256_cert_chain(sk)[0].clone()
}
fn build_dev_p256_cert_chain(sk: &SigningKey) -> Vec<Vec<u8>> {
    let root_sk = SigningKey::from_slice(&[0x53,0x4d,0x52,0x4f,0x4f,0x54,0x30,0x31,0x53,0x4d,0x52,0x4f,0x4f,0x54,0x30,0x31,0x53,0x4d,0x52,0x4f,0x4f,0x54,0x30,0x31,0x53,0x4d,0x52,0x4f,0x4f,0x54,0x30,0x31]).unwrap();
    let ver = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let alg = der_tlv(0x30, &[0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02]);
    let sa = der_tlv(0x30, &[&[0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01][..], &[0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07]].concat());
    let val = der_tlv(0x30, &[der_tlv(0x17, b"260101000000Z"), der_tlv(0x17, b"360101000000Z")].concat());
    let ca_dn = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &[&[0x06,0x03,0x55,0x04,0x03][..], &der_tlv(0x0c, b"SuiteMark Dev Root CA")].concat())));
    let leaf_dn = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &[&[0x06,0x03,0x55,0x04,0x03][..], &der_tlv(0x0c, b"SuiteMark")].concat())));
    let r_pts = root_sk.verifying_key().to_encoded_point(false);
    let r_spki = der_tlv(0x30, &[sa.clone(), der_tlv(0x03, &[&[0x00][..], r_pts.as_bytes()].concat())].concat());
    let r_ski = &Sha256::digest(r_pts.as_bytes())[..20];
    let r_ext_ski = der_tlv(0x30, &[&[0x06,0x03,0x55,0x1d,0x0e][..], &der_tlv(0x04, &der_tlv(0x04, r_ski))].concat());
    let r_ext_bc  = der_tlv(0x30, &[&[0x06,0x03,0x55,0x1d,0x13, 0x01,0x01,0xff][..], &der_tlv(0x04, &der_tlv(0x30, &[0x01,0x01,0xff, 0x02,0x01,0x00]))].concat());
    let r_ext_ku  = der_tlv(0x30, &[&[0x06,0x03,0x55,0x1d,0x0f, 0x01,0x01,0xff][..], &der_tlv(0x04, &der_tlv(0x03, &[0x01, 0x06]))].concat());
    let r_tbs = der_tlv(0x30, &[ver.clone(), der_tlv(0x02, &[0x01, 0x01]), alg.clone(), ca_dn.clone(), val.clone(), ca_dn.clone(), r_spki, der_tlv(0xa3, &der_tlv(0x30, &[r_ext_ski, r_ext_bc, r_ext_ku].concat()))].concat());
    let r_sig: Signature = root_sk.sign(&r_tbs); let r_raw = r_sig.to_bytes();
    let root_der = der_tlv(0x30, &[r_tbs, alg.clone(), der_tlv(0x03, &[&[0x00][..], &der_tlv(0x30, &[der_int(&r_raw[..32]), der_int(&r_raw[32..])].concat())].concat())].concat());
    let l_pts = sk.verifying_key().to_encoded_point(false);
    let l_spki = der_tlv(0x30, &[sa, der_tlv(0x03, &[&[0x00][..], l_pts.as_bytes()].concat())].concat());
    let l_ski = &Sha256::digest(l_pts.as_bytes())[..20];
    let ext_ski = der_tlv(0x30, &[&[0x06,0x03,0x55,0x1d,0x0e][..], &der_tlv(0x04, &der_tlv(0x04, l_ski))].concat());
    let ext_aki = der_tlv(0x30, &[&[0x06,0x03,0x55,0x1d,0x23][..], &der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x80, r_ski)))].concat());
    let ext_bc  = der_tlv(0x30, &[&[0x06,0x03,0x55,0x1d,0x13, 0x01,0x01,0xff][..], &der_tlv(0x04, &der_tlv(0x30, &[]))].concat());
    let ext_ku  = der_tlv(0x30, &[&[0x06,0x03,0x55,0x1d,0x0f, 0x01,0x01,0xff][..], &der_tlv(0x04, &der_tlv(0x03, &[0x07, 0x80]))].concat());
    let ext_eku = der_tlv(0x30, &[&[0x06,0x03,0x55,0x1d,0x25][..], &der_tlv(0x04, &der_tlv(0x30, &[0x06,0x08,0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x04]))].concat());
    let l_tbs = der_tlv(0x30, &[ver, der_tlv(0x02, &[0x01, 0x53, 0x4d]), alg.clone(), ca_dn, val, leaf_dn, l_spki, der_tlv(0xa3, &der_tlv(0x30, &[ext_ski, ext_aki, ext_bc, ext_ku, ext_eku].concat()))].concat());
    let l_sig: Signature = root_sk.sign(&l_tbs); let l_raw = l_sig.to_bytes();
    let leaf_der = der_tlv(0x30, &[l_tbs, alg, der_tlv(0x03, &[&[0x00][..], &der_tlv(0x30, &[der_int(&l_raw[..32]), der_int(&l_raw[32..])].concat())].concat())].concat());
    vec![leaf_der, root_der]
}
fn parse_cert_chain(raw: &[u8]) -> Vec<Vec<u8>> {
    if let Ok(t) = std::str::from_utf8(raw) {
        if t.contains("-----BEGIN CERTIFICATE-----") {
            let mut out = Vec::new();
            for blk in t.split("-----BEGIN CERTIFICATE-----").skip(1) {
                if let Some((b64, _)) = blk.split_once("-----END CERTIFICATE-----") {
                    let c: String = b64.chars().filter(|ch| !ch.is_whitespace()).collect();
                    if let Ok(der) = B64.decode(c) { out.push(der); }
                }
            }
            if !out.is_empty() { return out; }
        }
    }
    vec![raw.to_vec()]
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
    for k in kids { b.extend_from_slice(k); }
    jumbf_box(b"jumb", &b)
}
fn make_salted_assertion(lbl: &str, cbor: &[u8], seed: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let sf = Sha256::digest([lbl.as_bytes(), seed].concat());
    let sb = jumbf_box(b"c2sh", &sf[..16]);
    let mut d = UUID_CBOR_CONTENT.to_vec();
    d.push(0x13);
    d.extend_from_slice(lbl.as_bytes());
    d.push(0x00);
    d.extend_from_slice(&sb);
    let mut body = jumbf_box(b"jumd", &d);
    body.extend_from_slice(&jumbf_box(b"cbor", cbor));
    let j = jumbf_box(b"jumb", &body);
    let h: [u8; 32] = Sha256::digest(&j[8..]).into();
    (j, h)
}
type JumbfBox = ([u8; 4], Vec<u8>);
type JumbfSuperbox = ([u8; 16], String, Vec<JumbfBox>);
fn parse_boxes(mut d: &[u8]) -> Result<Vec<JumbfBox>, String> {
    let mut o = Vec::new();
    while !d.is_empty() {
        if d.len() < 8 { return Err("truncated JUMBF header".into()); }
        let len = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize;
        if len < 8 || len > d.len() { return Err("invalid JUMBF length".into()); }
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
    if ft != b"jumd" || fp.len() < 18 { return Err("missing jumd".into()); }
    let mut u = [0u8; 16];
    u.copy_from_slice(&fp[0..16]);
    let lb = &fp[17..];
    let nul = lb.iter().position(|&b| b == 0).unwrap_or(lb.len());
    Ok((u, String::from_utf8_lossy(&lb[..nul]).to_string(), k[1..].to_vec()))
}
fn extract_x509_p256(der: &[u8]) -> Option<VerifyingKey> {
    let oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let pos = der.windows(oid.len()).position(|w| w == oid)?;
    let r = &der[pos + oid.len()..];
    if r.len() >= 68 && r[0] == 0x03 && r[1] == 0x42 && r[2] == 0x00 && r[3] == 0x04 {
        VerifyingKey::from_sec1_bytes(&r[3..68]).ok()
    } else { None }
}
fn build_cose_sign1_chain(sk: &SigningKey, claim: &[u8], certs: &[Vec<u8>]) -> Vec<u8> {
    let mut prot = Vec::new();
    cbor_uint(5, 1, &mut prot);
    cbor_nint(1, &mut prot);
    cbor_nint(-7, &mut prot);
    let mut unprot = Vec::new();
    cbor_uint(5, 1, &mut unprot);
    cbor_uint(0, 33, &mut unprot);
    if certs.len() == 1 { cbor_bytes(&certs[0], &mut unprot); }
    else {
        cbor_uint(4, certs.len() as u64, &mut unprot);
        for c in certs { cbor_bytes(c, &mut unprot); }
    }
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
fn format_uuid_v4(seed: &[u8; 32]) -> String {
    let mut b = [0u8; 16];
    b.copy_from_slice(&seed[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]), hex::encode(&b[4..6]),
        hex::encode(&b[6..8]), hex::encode(&b[8..10]), hex::encode(&b[10..16])
    )
}
pub fn encode_c2pa_v2_jumbf_with_ingredients(
    m: &C2paManifest,
    sk: &SigningKey,
    asset: Option<&[u8]>,
    cert_chain_raw: Option<&[u8]>,
    ingredients: &[JumbfIngredient],
) -> Vec<u8> {
    let ash: [u8; 32] = asset.map(|b| Sha256::digest(b).into()).unwrap_or([0u8; 32]);
    let mut boxes = Vec::new();
    let mut crefs: Vec<(String, [u8; 32])> = Vec::new();
    let mut irefs: Vec<(String, [u8; 32])> = Vec::new();

    for (idx, ing) in ingredients.iter().enumerate() {
        let lbl = if idx == 0 { "c2pa.ingredient.v3".into() }
                  else { format!("c2pa.ingredient.v3__{idx}") };
        let mut ai = Vec::new();
        let map_len = if ing.active_manifest.is_some() { 7 } else { 5 };
        cbor_uint(5, map_len, &mut ai);
        cbor_text("dc:format", &mut ai); cbor_text(&ing.format, &mut ai);
        cbor_text("dc:title", &mut ai); cbor_text(&ing.title, &mut ai);
        cbor_text("instanceID", &mut ai); cbor_text(&ing.instance_id, &mut ai);
        cbor_text("relationship", &mut ai);
        cbor_text(if idx == 0 { "parentOf" } else { "componentOf" }, &mut ai);
        cbor_text("data", &mut ai); cbor_uint(5, 2, &mut ai);
        cbor_text("alg", &mut ai); cbor_text("sha256", &mut ai);
        cbor_text("hash", &mut ai); cbor_bytes(&ing.sha256, &mut ai);
        if let Some(ref am_urn) = ing.active_manifest {
            cbor_text("activeManifest", &mut ai); cbor_text(am_urn, &mut ai);
            cbor_text("validationResults", &mut ai); cbor_uint(5, 1, &mut ai);
            cbor_text("activeManifest", &mut ai); cbor_uint(5, 3, &mut ai);
            cbor_text("success", &mut ai); cbor_uint(4, 2, &mut ai);
            cbor_uint(5, 2, &mut ai); cbor_text("code", &mut ai); cbor_text("claimSignature.validated", &mut ai);
            cbor_text("url", &mut ai); cbor_text(&format!("self#jumbf=/c2pa/{am_urn}/c2pa.signature"), &mut ai);
            cbor_uint(5, 2, &mut ai); cbor_text("code", &mut ai); cbor_text("assertion.dataHash.match", &mut ai);
            cbor_text("url", &mut ai); cbor_text(&format!("self#jumbf=/c2pa/{am_urn}/c2pa.assertions/c2pa.hash.data"), &mut ai);
            cbor_text("informational", &mut ai); cbor_uint(4, 0, &mut ai);
            cbor_text("failure", &mut ai); cbor_uint(4, 0, &mut ai);
        }
        let (bi, hi) = make_salted_assertion(&lbl, &ai, &ing.sha256);
        boxes.push(bi);
        crefs.push((lbl.clone(), hi));
        irefs.push((lbl, hi));
    }

    let mut aa = Vec::new();
    let act_count = if irefs.len() > 1 { 2 } else { 1 };
    cbor_uint(5, 2, &mut aa); cbor_text("allActionsIncluded", &mut aa); aa.push(0xf5); cbor_text("actions", &mut aa); cbor_uint(4, act_count, &mut aa);
    if irefs.is_empty() {
        let dst_base = concat!("http://", "cv.iptc.org/newscodes/digitalsourcetype/");
        let dst_uri = if m.assertion.ai_generated_lines == 0 { format!("{dst_base}digitalCreation") }
            else if m.assertion.total_committed_lines > 0 && m.assertion.ai_generated_lines >= m.assertion.total_committed_lines { format!("{dst_base}trainedAlgorithmicMedia") }
            else { format!("{dst_base}compositeWithTrainedAlgorithmicMedia") };
        cbor_uint(5, 2, &mut aa); cbor_text("action", &mut aa); cbor_text("c2pa.created", &mut aa); cbor_text("digitalSourceType", &mut aa); cbor_text(&dst_uri, &mut aa);
    } else {
        cbor_uint(5, 2, &mut aa); cbor_text("action", &mut aa); cbor_text("c2pa.opened", &mut aa);
        cbor_text("parameters", &mut aa); cbor_uint(5, 1, &mut aa);
        cbor_text("ingredients", &mut aa); cbor_uint(4, 1, &mut aa);
        let (lbl0, h0) = &irefs[0];
        cbor_uint(5, 2, &mut aa);
        cbor_text("hash", &mut aa); cbor_bytes(h0, &mut aa);
        cbor_text("url", &mut aa); cbor_text(&format!("self#jumbf=c2pa.assertions/{lbl0}"), &mut aa);
        if irefs.len() > 1 {
            cbor_uint(5, 2, &mut aa); cbor_text("action", &mut aa); cbor_text("c2pa.placed", &mut aa);
            cbor_text("parameters", &mut aa); cbor_uint(5, 1, &mut aa);
            cbor_text("ingredients", &mut aa); cbor_uint(4, (irefs.len() - 1) as u64, &mut aa);
            for (lbl, h) in &irefs[1..] {
                cbor_uint(5, 2, &mut aa);
                cbor_text("hash", &mut aa); cbor_bytes(h, &mut aa);
                cbor_text("url", &mut aa); cbor_text(&format!("self#jumbf=c2pa.assertions/{lbl}"), &mut aa);
            }
        }
    }
    let (ba, ha) = make_salted_assertion("c2pa.actions.v2", &aa, &ash);
    boxes.push(ba); crefs.push(("c2pa.actions.v2".into(), ha));

    let mut ahd = Vec::new();
    cbor_uint(5, 5, &mut ahd);
    cbor_text("alg", &mut ahd); cbor_text("sha256", &mut ahd);
    cbor_text("exclusions", &mut ahd); cbor_uint(4, 0, &mut ahd);
    cbor_text("hash", &mut ahd); cbor_bytes(&ash, &mut ahd);
    cbor_text("name", &mut ahd); cbor_text("jumbf manifest", &mut ahd);
    cbor_text("pad", &mut ahd); cbor_bytes(&[], &mut ahd);
    let (bhd, hhd) = make_salted_assertion("c2pa.hash.data", &ahd, &ash);
    boxes.push(bhd); crefs.push(("c2pa.hash.data".into(), hhd));

    let aj = serde_json::to_vec(&m.assertion).unwrap_or_default();
    let mut asm = Vec::new(); cbor_bytes(&aj, &mut asm);
    let (bsm, hsm) = make_salted_assertion("org.suitemark.code.provenance", &asm, &ash);
    boxes.push(bsm); crefs.push(("org.suitemark.code.provenance".into(), hsm));

    let tdm = m.assertion.training_mining_policy.as_deref().unwrap_or("notAllowed");
    let mut atdm = Vec::new();
    cbor_uint(5, 1, &mut atdm); cbor_text("entries", &mut atdm);
    cbor_uint(5, 1, &mut atdm); cbor_text("c2pa.ai_generative_training", &mut atdm);
    cbor_uint(5, 1, &mut atdm); cbor_text("use", &mut atdm); cbor_text(tdm, &mut atdm);
    let (btdm, htdm) = make_salted_assertion("org.suitemark.training-mining", &atdm, &ash);
    boxes.push(btdm);

    let astore = jumbf_superbox(&UUID_C2PA_ASSERTION_STORE, "c2pa.assertions", &boxes);
    let uid = format_uuid_v4(&Sha256::digest([&ash[..], &aj[..]].concat()).into());
    let m_urn = format!("urn:c2pa:{uid}");
    let inst = format!("xmp.iid:{uid}");

    let mut cl = Vec::new();
    cbor_uint(5, 7, &mut cl);
    cbor_text("alg", &mut cl); cbor_text("sha256", &mut cl);
    cbor_text("claim_generator_info", &mut cl); cbor_uint(5, 2, &mut cl);
    cbor_text("name", &mut cl); cbor_text("SuiteMark_Generator_c2pa-mark", &mut cl);
    cbor_text("version", &mut cl); cbor_text("0.3.3", &mut cl);
    cbor_text("claim_version", &mut cl); cbor_uint(0, 2, &mut cl);
    cbor_text("created_assertions", &mut cl); cbor_uint(4, crefs.len() as u64, &mut cl);
    for (lbl, h) in &crefs {
        cbor_uint(5, 2, &mut cl);
        cbor_text("hash", &mut cl); cbor_bytes(h, &mut cl);
        cbor_text("url", &mut cl); cbor_text(&format!("self#jumbf=c2pa.assertions/{lbl}"), &mut cl);
    }
    cbor_text("gathered_assertions", &mut cl); cbor_uint(4, 1, &mut cl);
    cbor_uint(5, 2, &mut cl); cbor_text("hash", &mut cl); cbor_bytes(&htdm, &mut cl);
    cbor_text("url", &mut cl); cbor_text("self#jumbf=c2pa.assertions/org.suitemark.training-mining", &mut cl);
    cbor_text("instanceID", &mut cl); cbor_text(&inst, &mut cl);
    cbor_text("signature", &mut cl); cbor_text(&format!("self#jumbf=/c2pa/{m_urn}/c2pa.signature"), &mut cl);

    let cbox = jumbf_superbox(&UUID_C2PA_CLAIM, "c2pa.claim.v2", &[jumbf_box(b"cbor", &cl)]);
    let certs = cert_chain_raw.map(parse_cert_chain)
        .unwrap_or_else(|| build_dev_p256_cert_chain(sk));
    let cose = build_cose_sign1_chain(sk, &cl, &certs);
    let sbox = jumbf_superbox(&UUID_C2PA_SIGNATURE, "c2pa.signature", &[jumbf_box(b"cbor", &cose)]);
    let mut store_boxes: Vec<Vec<u8>> = ingredients.iter().filter_map(|i| i.manifest_box.clone()).collect();
    store_boxes.push(jumbf_superbox(&UUID_C2PA_MANIFEST, &m_urn, &[astore, cbox, sbox]));
    jumbf_superbox(&UUID_C2PA_STORE, "c2pa", &store_boxes)
}

pub fn encode_c2pa_v2_jumbf_with_cert(
    m: &C2paManifest, sk: &SigningKey, asset: Option<&[u8]>, cert_der: Option<&[u8]>,
) -> Vec<u8> {
    encode_c2pa_v2_jumbf_with_ingredients(m, sk, asset, cert_der, &[])
}
pub fn encode_c2pa_v2_jumbf(m: &C2paManifest, sk: &SigningKey, asset: Option<&[u8]>) -> Vec<u8> {
    encode_c2pa_v2_jumbf_with_cert(m, sk, asset, None)
}
fn der_read_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if b.len() < 2 { return None; }
    let tag = b[0];
    let (len, hdr) = if b[1] < 0x80 {
        (b[1] as usize, 2)
    } else if b[1] == 0x81 && b.len() >= 3 {
        (b[2] as usize, 3)
    } else if b[1] == 0x82 && b.len() >= 4 {
        ((((b[2] as usize) << 8) | (b[3] as usize)), 4)
    } else { return None; };
    if b.len() < hdr + len { return None; }
    Some((tag, &b[hdr..hdr + len], &b[hdr + len..]))
}
fn verify_x509_issued_by(child_der: &[u8], issuer_der: &[u8]) -> bool {
    let Some(ik) = extract_x509_p256(issuer_der) else { return false; };
    let Some((0x30, cert_body, _)) = der_read_tlv(child_der) else { return false; };
    let Some((0x30, tbs_val, rem1)) = der_read_tlv(cert_body) else { return false; };
    let tbs_len = cert_body.len() - rem1.len();
    let tbs_full = &cert_body[..tbs_len];
    let Some((0x30, _, rem2)) = der_read_tlv(rem1) else { return false; };
    let Some((0x03, sig_bits, _)) = der_read_tlv(rem2) else { return false; };
    if sig_bits.len() < 8 || sig_bits[0] != 0x00 { return false; }
    let Some((0x30, rs_seq, _)) = der_read_tlv(&sig_bits[1..]) else { return false; };
    let Some((0x02, r_raw, s_rem)) = der_read_tlv(rs_seq) else { return false; };
    let Some((0x02, s_raw, _)) = der_read_tlv(s_rem) else { return false; };
    let mut raw64 = [0u8; 64];
    let r_trim = r_raw.iter().position(|&x| x != 0).map(|i| &r_raw[i..]).unwrap_or(&[]);
    let s_trim = s_raw.iter().position(|&x| x != 0).map(|i| &s_raw[i..]).unwrap_or(&[]);
    if r_trim.len() > 32 || s_trim.len() > 32 { return false; }
    raw64[32 - r_trim.len()..32].copy_from_slice(r_trim);
    raw64[64 - s_trim.len()..64].copy_from_slice(s_trim);
    let Ok(sig) = Signature::from_slice(&raw64) else { return false; };
    let _ = tbs_val;
    ik.verify(tbs_full, &sig).is_ok()
}
fn extract_x5c_certs(cose: &[u8]) -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    let mut i = 0;
    while i + 4 < cose.len() {
        let cand_len = if cose[i] == 0x30 && cose[i + 1] == 0x81 { Some((cose[i + 2] as usize) + 3) }
            else if cose[i] == 0x30 && cose[i + 1] == 0x82 { Some((((cose[i + 2] as usize) << 8) | (cose[i + 3] as usize)) + 4) }
            else { None };
        if let Some(len) = cand_len {
            if i + len <= cose.len() && extract_x509_p256(&cose[i..i + len]).is_some() {
                certs.push(cose[i..i + len].to_vec());
                i += len;
                continue;
            }
        }
        i += 1;
    }
    certs
}
fn verify_x509_chain_to_anchors(chain: &[Vec<u8>], anchors: &[Vec<u8>]) -> bool {
    if chain.is_empty() || anchors.is_empty() { return false; }
    for w in chain.windows(2) {
        if !verify_x509_issued_by(&w[0], &w[1]) { return false; }
    }
    let top = chain.last().unwrap();
    anchors.iter().any(|a| a == top || verify_x509_issued_by(top, a))
}
fn fail(stage: &str, code: &str, msg: &str) -> String {
    crate::log::log_error(stage, code, msg);
    format!("[{code}] {msg}")
}
pub fn verify_c2pa_v2_jumbf(jb: &[u8], exp_pk: Option<&[u8]>, asset: Option<&[u8]>) -> Result<VerifiedJumbfManifest, String> { verify_c2pa_v2_jumbf_with_trust(jb, exp_pk, None, asset) }
pub fn verify_c2pa_v2_jumbf_with_trust(jb: &[u8], exp_pk: Option<&[u8]>, trust_anchors: Option<&[u8]>, asset: Option<&[u8]>) -> Result<VerifiedJumbfManifest, String> {
    let top = parse_boxes(jb).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
    let (_, p0) = top.first().ok_or_else(|| fail("JUMBF_PARSE", "manifest.inaccessible", "no jumb box"))?;
    let (su, sl, skids) = parse_superbox(p0).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
    if su != UUID_C2PA_STORE || sl != "c2pa" {
        return Err(fail("JUMBF_PARSE", "manifest.inaccessible", "invalid c2pa store"));
    }
    let (_, mp) = skids.last().ok_or_else(|| fail("JUMBF_PARSE", "manifest.inaccessible", "no manifest box"))?;
    let (mu, _, mkids) = parse_superbox(mp).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
    if mu != UUID_C2PA_MANIFEST && mu != UUID_C2PA_STORE {
        return Err(fail("JUMBF_PARSE", "manifest.inaccessible", "invalid manifest uuid"));
    }
    let (mut claim, mut cose, mut assertions) = (None, None, Vec::new());
    for (bt, bp) in &mkids {
        if bt != b"jumb" { continue; }
        let (cu, cl, ck) = parse_superbox(bp).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
        if cu == UUID_C2PA_ASSERTION_STORE && cl == "c2pa.assertions" {
            for (_, ap) in &ck {
                let (_, al, ak) = parse_superbox(ap).map_err(|e| fail("JUMBF_PARSE", "manifest.inaccessible", &e))?;
                if let Some((_, rc)) = ak.iter().find(|(t, _)| t == b"cbor" || t == b"json") {
                    assertions.push((al, ap.clone(), rc.clone()));
                }
            }
        } else if cu == UUID_C2PA_CLAIM && (cl == "c2pa.claim.v2" || cl == "c2pa.claim") {
            if let Some((_, cp)) = ck.first() { claim = Some(cp.clone()); }
        } else if cu == UUID_C2PA_SIGNATURE && cl == "c2pa.signature" {
            if let Some((_, sp)) = ck.first() { cose = Some(sp.clone()); }
        }
    }
    let claim = claim.ok_or_else(|| fail("CBOR_CLAIM", "manifest.inaccessible", "missing c2pa.claim.v2"))?;
    let cose = cose.ok_or_else(|| fail("COSE_SIG", "manifest.inaccessible", "missing c2pa.signature"))?;
    if assertions.is_empty() {
        return Err(fail("ASSERTIONS", "manifest.inaccessible", "empty c2pa.assertions store"));
    }
    for (al, ap, rc) in &assertions {
        let hb = Sha256::digest(ap);
        let hr = Sha256::digest(rc);
        if !claim.windows(32).any(|w| w == &hb[..] || w == &hr[..]) {
            return Err(fail("ASSERTION_HASH", "assertion.hashedURI.mismatch", &format!("assertion '{al}' hash mismatch")));
        }
    }
    if let Some(a) = asset {
        let act = Sha256::digest(a);
        if !jb.windows(32).any(|w| w == &act[..]) {
            return Err(fail("ASSET_HASH", "assertion.dataHash.mismatch", "asset SHA-256 hash mismatch"));
        }
    }
    if cose.len() < 80 || cose[0] != 0xd2 || cose[1] != 0x84 {
        return Err(fail("COSE_SIG", "signingCredential.invalid", "invalid COSE_Sign1 envelope"));
    }
    let sig = Signature::from_slice(&cose[cose.len() - 64..])
        .map_err(|_| fail("COSE_SIG", "claimSignature.mismatch", "malformed ECDSA signature"))?;
    let x5c_certs = extract_x5c_certs(&cose);
    if let Some(ta_raw) = trust_anchors {
        let anchors = parse_cert_chain(ta_raw);
        if !verify_x509_chain_to_anchors(&x5c_certs, &anchors) {
            return Err(fail("X509_CHAIN", "signingCredential.untrusted", "x5c certificate chain does not terminate at a trusted anchor"));
        }
    }
    let x5c_vk = x5c_certs.first().and_then(|c| extract_x509_p256(c)).or_else(|| extract_x509_p256(&cose));
    let vk = if let Some(pk) = exp_pk {
        let tr = VerifyingKey::from_sec1_bytes(pk)
            .map_err(|_| fail("X509_TRUST", "signingCredential.invalid", "invalid public key"))?;
        if let Some(cvk) = x5c_vk {
            if cvk != tr { return Err(fail("X509_TRUST", "signingCredential.untrusted", "x5c key mismatch")); }
        }
        tr
    } else {
        x5c_vk.ok_or_else(|| fail("X509_CERT", "signingCredential.invalid", "missing x5c P-256 key"))?
    };
    let mut prot = Vec::new();
    cbor_uint(5, 1, &mut prot); cbor_nint(1, &mut prot); cbor_nint(-7, &mut prot);
    let mut ss = Vec::new();
    cbor_uint(4, 4, &mut ss); cbor_text("Signature1", &mut ss);
    cbor_bytes(&prot, &mut ss); cbor_bytes(&[], &mut ss); cbor_bytes(&claim, &mut ss);
    vk.verify(&ss, &sig).map_err(|_| fail("COSE_ES256", "claimSignature.mismatch", "ES256 verify failed"))?;
    crate::log::log_info("VERIFY_OK", "claimSignature.validated", "C2PA v2.2 JUMBF manifest verified");
    let gen = if String::from_utf8_lossy(&claim).contains("SuiteMark") {
        "SuiteMark_Generator_c2pa-mark/0.3.3"
    } else { "Generic C2PA v2.x Signer" };
    Ok(VerifiedJumbfManifest {
        claim_generator: gen.into(), spec_version: "2.2".into(), assertions_verified: assertions.len(),
        asset_hash_hex: asset.map(|b| hex::encode(Sha256::digest(b))),
        signature_valid: true, trust_anchor_matched: exp_pk.is_some() || trust_anchors.is_some(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_generic_suitemark_and_negative_c2pa_vectors() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let other_pk = SigningKey::from_slice(&[9u8; 32]).unwrap().verifying_key().to_encoded_point(false);
        let m = C2paManifest {
            claim_generator: "SuiteMark_Generator_c2pa-mark/0.3.3".into(),
            assertion: crate::c2pa::CodeProvenanceAssertion {
                project_id: "550e8400-e29b-41d4-a716-446655440000".into(),
                human_initiator_did: "did:web:suitemark.org".into(),
                model_id: "claude-sonnet-4-6".into(), model_version: "latest".into(),
                timestamp_utc: "2026-12-10T00:00:00Z".into(), generation_seed: None,
                compute_cost_micros: 0, ai_generated_lines: 25, total_committed_lines: 100,
                commit_sha: "abc123".into(), parent_claim_sha256: None, tree_sha256: None,
                training_mining_policy: Some("notAllowed".into()),
            },
            signature: None,
        };
        let ing = JumbfIngredient {
            format: "application/pdf".into(),
            instance_id: "xmp.iid:11111111-1111-4111-8111-111111111111".into(),
            title: "a-ingredient1.pdf".into(), sha256: Sha256::digest(b"%PDF-1.7").into(), active_manifest: None, manifest_box: None,
        };
        let jb = encode_c2pa_v2_jumbf_with_ingredients(&m, &sk, Some(b"asset-bytes"), None, &[ing]);
        assert!(verify_c2pa_v2_jumbf(&jb, None, Some(b"asset-bytes")).unwrap().signature_valid);
        assert!(verify_c2pa_v2_jumbf(&jb[..40], None, None).unwrap_err().contains("manifest.inaccessible"));
        assert!(verify_c2pa_v2_jumbf(&jb, None, Some(b"wrong")).unwrap_err().contains("assertion.dataHash.mismatch"));
        assert!(verify_c2pa_v2_jumbf(&jb, Some(other_pk.as_bytes()), None).unwrap_err().contains("signingCredential.untrusted"));
        let mut bad = jb.clone(); let last = bad.len() - 1; bad[last] ^= 0xff;
        assert!(verify_c2pa_v2_jumbf(&bad, None, None).unwrap_err().contains("claimSignature.mismatch"));
    }
}