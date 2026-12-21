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

fn signing_key() -> Result<PrivateKey> {
    Ok(PrivateKey::from_bytes(
        &fs::read("issuer.key")?,
        Algorithm::Ed25519,
    )?)
}

fn init() -> Result<()> {
    if !Path::new("issuer.key").exists() {
        let key = PrivateKey::new();
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open("issuer.key")?
            .write_all(&key.to_bytes())?;
    }
    let public = signing_key()?.public().to_bytes();
    if Path::new("public.bin").exists() && fs::read("public.bin")? != public {
        return Err("public key mismatch".into());
    }
    fs::write("public.bin", &public)?;
    let bytes = public
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    fs::write(
        "atelier_key.h",
        format!("static const uint8_t root_key[32] = {{{bytes}}};\n"),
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
    let public = PublicKey::from_bytes(&fs::read("public.bin")?, Algorithm::Ed25519)?;
    let action = req["action"].as_str().ok_or("missing action")?;
    let token = if action == "issue" {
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
        Biscuit::builder().code(source)?.build(&signing_key()?)?
    } else {
        let text = req["token"].as_str().ok_or("missing token")?;
        if text.len() > 2048 {
            return Err("oversize".into());
        }
        let parent = Biscuit::from_base64(text, public.clone())?;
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
                parent.append(BlockBuilder::new().code(*rule)?)?
            }
            _ => return Err("invalid request".into()),
        }
    };
    let bytes = token.to_vec()?;
    let wire = SerializedBiscuit::<PrivateKey>::from_slice(&bytes, public)?;
    let sealed = wire.proof.is_sealed();
    let share = if sealed { token.clone() } else { token.seal()? };
    if token.block_count() > 6 || share.to_vec()?.len() > 1536 {
        return Err("station limit".into());
    }
    let mut blocks = Vec::new();
    for (i, id) in token.revocation_identifiers().iter().enumerate() {
        blocks.push(json!({"source":token.print_block_source(i)?,"id":hex::encode(id)}));
    }
    Ok(
        json!({"sealed":sealed,"token":token.to_base64()?,"share":share.to_base64()?,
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
