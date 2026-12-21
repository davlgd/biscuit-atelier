//! Local demonstration only. Run in build/atelier. The private key is
//! generated once, never serialized into a token or flashed on the board.
use biscuit_auth::{
    format::SerializedBiscuit, Algorithm, Biscuit, BlockBuilder, PrivateKey, PublicKey,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy)]
struct Suite {
    name: &'static str,
    alg: Algorithm,
    private: &'static str,
    public: &'static str,
    width: usize,
}

const SUITES: [Suite; 3] = [
    Suite {
        name: "ed25519",
        alg: Algorithm::Ed25519,
        private: "issuer.key",
        public: "public.bin",
        width: 32,
    },
    Suite {
        name: "p256",
        alg: Algorithm::Secp256r1,
        private: "issuer-p256.key",
        public: "public-p256.bin",
        width: 33,
    },
    Suite {
        name: "p384",
        alg: Algorithm::Secp384r1,
        private: "issuer-p384.key",
        public: "public-p384.bin",
        width: 49,
    },
];

impl Suite {
    fn signing_key(self) -> Result<PrivateKey> {
        Ok(PrivateKey::from_bytes(&fs::read(self.private)?, self.alg)?)
    }
    fn root(self) -> Result<PublicKey> {
        Ok(PublicKey::from_bytes(&fs::read(self.public)?, self.alg)?)
    }
    fn fresh(self) -> PrivateKey {
        PrivateKey::new_with_algorithm(self.alg)
    }
    fn verify(self, text: &str) -> Result<Biscuit> {
        let mut limits = biscuit_auth::DeserializationLimits::allow_everything();
        limits.max_token_size = 1536;
        limits.max_blocks = 6;
        limits.allowed_internal_signing_algorithms = Some(std::iter::once(self.alg).collect());
        limits.allow_attenuations_with_external_signatures = false;
        let token = Biscuit::from_base64_with_limits(text, self.root()?, &limits)?;
        if token.root_key_id().is_some() {
            return Err("unexpected root id".into());
        }
        Ok(token)
    }
}

fn init() -> Result<()> {
    let mut roots = Vec::new();
    for suite in SUITES {
        if !Path::new(suite.private).try_exists()? {
            if Path::new(suite.public).try_exists()? {
                return Err("missing issuer key".into());
            }
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(suite.private)?
                .write_all(&suite.fresh().to_bytes())?;
        }
        let public = suite.signing_key()?.public().to_bytes();
        if public.len() != suite.width
            || (Path::new(suite.public).try_exists()? && fs::read(suite.public)? != public)
        {
            return Err("public key mismatch".into());
        }
        fs::write(suite.public, &public)?;
        roots.extend_from_slice(&public);
    }
    let bytes = roots
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    fs::write(
        "atelier_key.h",
        format!("static const uint8_t root_keys[114] = {{{bytes}}};\n"),
    )?;
    Ok(())
}

const RULES: [(&str, &str); 6] = [
    ("reader", "check if operation(\"read\");"),
    (
        "team",
        "check if operation(\"read\") or operation(\"record\");",
    ),
    ("window", "check if window(\"open\");"),
    ("saved", "check if saved(true);"),
    ("A", "check if station(\"A\");"),
    ("B", "check if station(\"B\");"),
];

// Recognize only the workshop's fixed vocabulary, reconstructed from verified
// blocks even on import. This describes the editor, never a station decision.
#[derive(Default)]
struct Profile {
    rights: Vec<&'static str>,
    checks: Vec<&'static str>,
    known: bool,
}

impl Profile {
    fn read(token: &Biscuit) -> Result<Self> {
        let mut profile = Self::default();
        for line in token.print_block_source(0)?.lines() {
            let code = match line.trim() {
                "right(\"read\");" => "read",
                "right(\"record\");" => "record",
                "right(\"open\");" => "open",
                _ => return Ok(Self::default()),
            };
            profile.rights.push(code);
        }
        profile.known = !profile.rights.is_empty();
        for i in 1..token.block_count() {
            let source = token.print_block_source(i)?;
            let Some(&(name, _)) = RULES.iter().find(|(_, rule)| *rule == source.trim()) else {
                return Ok(Self::default());
            };
            if profile.reason(name).is_some() {
                return Ok(Self::default());
            }
            profile.rights.retain(|op| allows(name, op));
            profile.checks.push(name);
        }
        Ok(profile)
    }

    fn reason(&self, name: &str) -> Option<&'static str> {
        if !self.known {
            return Some("unknown");
        }
        if self.checks.contains(&name) {
            return Some("duplicate");
        }
        if matches!(name, "A" | "B") && self.checks.iter().any(|k| matches!(*k, "A" | "B")) {
            return Some("station");
        }
        if matches!(name, "reader" | "team") {
            let left = self.rights.iter().filter(|op| allows(name, op)).count();
            if left == 0 {
                return Some("empty");
            }
            if left == self.rights.len() {
                return Some("unchanged");
            }
        }
        None
    }

    fn describe(&self) -> Value {
        let mut reasons = json!({});
        for (name, _) in RULES {
            if let Some(reason) = self.reason(name) {
                reasons[name] = json!(reason);
            }
        }
        json!({"known":self.known,"rights":self.rights,"checks":self.checks,"disabled":reasons})
    }
}

fn allows(name: &str, op: &str) -> bool {
    match name {
        "reader" => op == "read",
        "team" => op == "read" || op == "record",
        _ => true,
    }
}

fn process(req: Value) -> Result<Value> {
    let suite;
    let action = req["action"].as_str().ok_or("missing action")?;
    let token = if action == "issue" {
        let selected = match req.get("algorithm") {
            None => "ed25519",
            Some(v) => v.as_str().ok_or("invalid algorithm")?,
        };
        suite = SUITES
            .iter()
            .copied()
            .find(|s| s.name == selected)
            .ok_or("unsupported algorithm")?;
        let mut source = String::new();
        for code in req["rights"].as_array().ok_or("missing rights")? {
            let rule = match code.as_str() {
                Some("read") => "right(\"read\");",
                Some("record") => "right(\"record\");",
                Some("open") => "right(\"open\");",
                _ => return Err("invalid right".into()),
            };
            if !source.contains(rule) {
                source.push_str(rule);
            }
        }
        if source.is_empty() {
            return Err("select at least one right".into());
        }
        Biscuit::builder().code(source)?.build_with_key_pair(
            &suite.signing_key()?,
            Default::default(),
            &suite.fresh(),
        )?
    } else {
        let text = req["token"].as_str().ok_or("missing token")?;
        if text.len() > 2048 {
            return Err("oversize".into());
        }
        if req.get("algorithm").is_some() {
            return Err("algorithm applies only to issuance".into());
        }
        let (found, parent) = SUITES
            .iter()
            .copied()
            .find_map(|s| s.verify(text).ok().map(|t| (s, t)))
            .ok_or("unknown token")?;
        suite = found;
        match action {
            "inspect" => parent,
            "seal" => parent.seal()?,
            "append" => {
                if parent.block_count() >= 6 {
                    return Err("block limit".into());
                }
                let name = req["rule"].as_str().ok_or("missing check")?;
                let (_, rule) = RULES
                    .iter()
                    .find(|(key, _)| *key == name)
                    .ok_or("invalid check")?;
                let profile = Profile::read(&parent)?;
                if profile.reason(name).is_some() {
                    return Err("not a useful restriction".into());
                }
                parent.append_with_key(&suite.fresh(), BlockBuilder::new().code(*rule)?)?
            }
            _ => return Err("invalid request".into()),
        }
    };
    let bytes = token.to_vec()?;
    let wire = SerializedBiscuit::<PrivateKey>::from_slice(&bytes, suite.root()?)?;
    let sealed = wire.proof.is_sealed();
    let share = if sealed { token.clone() } else { token.seal()? };
    if token.block_count() > 6 || share.to_vec()?.len() > 1536 {
        return Err("station limit".into());
    }
    let mut blocks = Vec::new();
    // Biscuit 7 appends equivalent DER identifiers after all block signatures.
    let ids = token.revocation_identifiers();
    for (i, id) in ids.iter().take(token.block_count()).enumerate() {
        let equivalent = ids.get(token.block_count() + i).map(hex::encode);
        blocks.push(json!({"source":token.print_block_source(i)?, "id":hex::encode(id), "equivalent":equivalent}));
    }
    Ok(
        json!({"algorithm":suite.name,"sealed":sealed,"token":token.to_base64()?,"share":share.to_base64()?,
              "blocks":blocks,"bytes":bytes.len(),"profile":Profile::read(&token)?.describe()}),
    )
}

// A separate host exercise. Its keys and credentials never reach the stations.
fn attestation() -> Result<()> {
    use biscuit_auth::{
        error::{FailedCheck, Logic, MatchedPolicy, Token},
        AuthorizerBuilder, AuthorizerLimits, ThirdPartyRequest,
    };

    let root = PrivateKey::new();
    let lab = PrivateKey::new();
    let other = PrivateKey::new();
    let key = hex::encode(lab.public().to_bytes());
    let parent = Biscuit::builder()
        .code(format!(
            r#"right("record"); check if calibrated("A") trusting ed25519/{key};"#
        ))?
        .build(&root)?;

    let signed = |signer: &PrivateKey, fact: &str| -> Result<Biscuit> {
        let request = parent.third_party_request()?.serialize()?;
        let block = ThirdPartyRequest::deserialize(&request)?
            .create_block(signer, BlockBuilder::new().fact(fact)?)?;
        Ok(parent.append_third_party(signer.public(), block)?)
    };

    let calibration = r#"calibrated("A")"#;
    let cases = [
        ("Sans attestation", parent.clone(), false),
        ("Autre laboratoire", signed(&other, calibration)?, false),
        (
            "Laboratoire reconnu, station B",
            signed(&lab, r#"calibrated("B")"#)?,
            false,
        ),
        (
            "Laboratoire reconnu, station A",
            signed(&lab, calibration)?,
            true,
        ),
    ];
    for (label, grant, expected) in cases {
        let token = Biscuit::from(&grant.seal()?.to_vec()?, root.public())?;
        let mut auth = AuthorizerBuilder::new()
            .set_limits(AuthorizerLimits {
                max_time: std::time::Duration::from_secs(2),
                ..Default::default()
            })
            .code(r#"allow if right("record");"#)?
            .build(&token)?;
        let allowed = match auth.authorize() {
            Ok(0) => true,
            Err(Token::FailedLogic(Logic::Unauthorized {
                policy: MatchedPolicy::Allow(0),
                checks,
            })) if matches!(checks.as_slice(), [FailedCheck::Block(b)]
                      if b.block_id == 0 && b.check_id == 0) =>
            {
                false
            }
            _ => return Err("unexpected authorization result".into()),
        };
        if allowed != expected {
            return Err("unexpected calibration decision".into());
        }
        let verdict = if allowed { "autorisé" } else { "refusé" };
        println!("{label} — enregistrement sur A {verdict}");
    }
    Ok(())
}

fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("attestation") {
        return attestation();
    }
    if std::env::args().nth(1).as_deref() == Some("init") {
        return init();
    }
    let mut data = String::new();
    io::stdin().take(8193).read_to_string(&mut data)?;
    if data.len() > 8192 {
        return Err("request limit".into());
    }
    let reply = process(serde_json::from_str(&data)?)?;
    println!("{reply}");
    Ok(())
}
