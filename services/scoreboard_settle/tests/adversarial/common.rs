//! Test harness: a throwaway RSA signer, a GitHub-shaped token builder, and a deterministic world.

use std::sync::atomic::{AtomicU64, Ordering};

use num_bigint::BigUint;
use scoreboard_settle::claims::{AUD_PREFIX, ISSUER, Policy};
use scoreboard_settle::crypto::{sha256, sha256_hex};
use scoreboard_settle::encode::{b64url_encode, hex};
use scoreboard_settle::jwks::Keyring;
use scoreboard_settle::receipt::{Action, Link, Receipt, SCHEMA};
use scoreboard_settle::settle::{self, Config, Object, Report};
use scoreboard_settle::state::State;
use serde_json::{Map, Value, json};

pub const T0: i64 = 1_800_000_000 - 1_800_000_000 % 86_400; // A day boundary, so day arithmetic is exact.
pub const DAY: i64 = 86_400;
pub const WORKFLOW_SHA: &str = "0123456789abcdef0123456789abcdef01234567";
pub const SECRET: &[u8] = b"test-only server secret, 32+ bytes long!";
const DIGEST_INFO: [u8; 19] = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];
static UNIQUE: AtomicU64 = AtomicU64::new(1);

pub fn unique() -> u64 {
    UNIQUE.fetch_add(1, Ordering::Relaxed)
}

fn from_hex(text: &str) -> BigUint {
    BigUint::parse_bytes(text.trim().as_bytes(), 16).expect("hex")
}

pub struct Signer {
    pub kid: String,
    n: BigUint,
    d: BigUint,
}

impl Signer {
    pub fn a() -> Self {
        Self { kid: "key-a".into(), n: from_hex(include_str!("../test_only_keys/a.n.hex")), d: from_hex(include_str!("../test_only_keys/a.d.hex")) }
    }

    pub fn b() -> Self {
        Self { kid: "key-b".into(), n: from_hex(include_str!("../test_only_keys/b.n.hex")), d: from_hex(include_str!("../test_only_keys/b.d.hex")) }
    }

    pub fn with_kid(self, kid: &str) -> Self {
        Self { kid: kid.into(), ..self }
    }

    pub fn modulus(&self) -> Vec<u8> {
        self.n.to_bytes_be()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let k = self.modulus().len();
        let mut em = vec![0x00, 0x01];
        em.extend(std::iter::repeat_n(0xff, k - 3 - 19 - 32));
        em.push(0x00);
        em.extend_from_slice(&DIGEST_INFO);
        em.extend_from_slice(&sha256(msg));
        let s = BigUint::from_bytes_be(&em).modpow(&self.d, &self.n).to_bytes_be();
        let mut out = vec![0u8; k - s.len()];
        out.extend(s);
        out
    }

    pub fn jwks(&self) -> String {
        json!({"keys": [{"kty": "RSA", "kid": self.kid, "alg": "RS256", "use": "sig",
                         "n": b64url_encode(&self.modulus()), "e": "AQAB", "x5c": ["ignored"]}]}).to_string()
    }
}

pub struct World {
    pub signer: Signer,
    pub ring: Keyring,
    pub policy: Policy,
}

impl World {
    pub fn new() -> Self {
        let signer = Signer::a();
        let ring = Keyring::from_fetches([(T0, signer.jwks().as_str())], T0);
        Self { signer, ring, policy: Policy::new([WORKFLOW_SHA.to_string()]) }
    }

    pub fn cfg(&self, now: i64) -> Config {
        Config { policy: self.policy.clone(), secret: SECRET.to_vec(), now }
    }

    pub fn run(&self, state: &State, objects: &[Object], now: i64) -> Report {
        settle::settle(state, objects, &self.cfg(now), &self.ring, &mut || [unique() as u8; 32].map(|b| b ^ (unique() as u8)))
    }

    pub fn run_with(&self, state: &State, objects: &[Object], now: i64, key: [u8; 32]) -> Report {
        settle::settle(state, objects, &self.cfg(now), &self.ring, &mut || key)
    }

    pub fn token(&self, header: Map<String, Value>, claims: &Map<String, Value>) -> String {
        let head = b64url_encode(Value::Object(header).to_string().as_bytes());
        let body = b64url_encode(Value::Object(claims.clone()).to_string().as_bytes());
        let sig = self.signer.sign(format!("{head}.{body}").as_bytes());
        format!("{head}.{body}.{}", b64url_encode(&sig))
    }
}

#[derive(Clone)]
pub struct Spec {
    pub repo: u64,
    pub owner: u64,
    pub iat: i64,
    pub created: i64,
    pub debt: u32,
    pub scope: u8,
    pub link: Link,
    pub action: Action,
    pub sha: String,
    pub jti: String,
    pub delete_repo: Option<String>,
}

impl Spec {
    pub fn new(repo: u64, owner: u64, at: i64) -> Self {
        let n = unique();
        Self { repo, owner, iat: at, created: at + 5, debt: 100, scope: 1, link: Link::None, action: Action::Submit, sha: format!("{n:040x}"), jti: format!("jti-{n}"), delete_repo: None }
    }

    /// Pins the server-recorded creation time (and moves `iat` to five seconds earlier).
    pub fn created(mut self, created: i64) -> Self {
        self.created = created;
        self.iat = created - 5;
        self
    }

    pub fn debt(mut self, debt: u32) -> Self {
        self.debt = debt;
        self
    }

    pub fn scope(mut self, scope: u8) -> Self {
        self.scope = scope;
        self
    }

    pub fn delete(mut self) -> Self {
        self.action = Action::Delete;
        self
    }

    pub fn link(mut self, link: Link) -> Self {
        self.link = link;
        self
    }

    pub fn receipt(&self) -> Receipt {
        Receipt {
            action: self.action,
            counts: [("clone".to_string(), self.debt)].into_iter().collect(),
            delete_repository_id: self.delete_repo.clone(),
            link: self.link,
            repository_id: self.repo.to_string(),
            schema: SCHEMA.into(),
            scope_digest: hex(&sha256(&[self.scope])),
            sha: self.sha.clone(),
            target_sha: "f".repeat(40),
            tool_digest: "e".repeat(64),
            tool_version: "0.14.0".into(),
        }
    }
}

pub fn default_claims(spec: &Spec, receipt_bytes: &[u8]) -> Map<String, Value> {
    let workflow = if spec.action == Action::Submit { "scoreboard.yml" } else { "scoreboard-delete.yml" };
    let value = json!({
        "iss": ISSUER, "aud": format!("{AUD_PREFIX}{}", sha256_hex(receipt_bytes)),
        "iat": spec.iat, "nbf": spec.iat, "exp": spec.iat + 300, "jti": spec.jti,
        "repository": format!("owner-{}/repo-{}", spec.owner, spec.repo), "repository_id": spec.repo.to_string(),
        "repository_owner": format!("owner-{}", spec.owner), "repository_owner_id": spec.owner.to_string(),
        "sha": spec.sha, "actor": "someone",
        "workflow_ref": format!("owner-{}/repo-{}/.github/workflows/measure.yml@refs/heads/main", spec.owner, spec.repo),
        "job_workflow_ref": format!("st-n/goodfence/.github/workflows/{workflow}@refs/tags/v0.14.0"),
        "job_workflow_sha": WORKFLOW_SHA, "runner_environment": "github-hosted", "event_name": "workflow_dispatch",
        "ref": "refs/heads/main", "ref_protected": "true", "repository_visibility": "public",
    });
    value.as_object().cloned().expect("object")
}

pub fn default_header(kid: &str) -> Map<String, Value> {
    json!({"alg": "RS256", "typ": "JWT", "kid": kid}).as_object().cloned().expect("object")
}

pub fn object_name(spec: &Spec) -> String {
    let kind = if spec.action == Action::Submit { "submit" } else { "delete" };
    format!("{kind}/{}/{}/{}.json", spec.owner, spec.repo, spec.iat.div_euclid(1800))
}

type Edit<'a> = Box<dyn Fn(&mut Map<String, Value>) + 'a>;

/// A valid object, with hooks to damage the header, the claims, the name or the receipt bytes.
pub struct Build<'a> {
    pub spec: &'a Spec,
    pub claims: Edit<'a>,
    pub header: Edit<'a>,
    pub name: Option<String>,
    pub receipt_bytes: Option<Vec<u8>>,
}

impl<'a> Build<'a> {
    pub fn new(spec: &'a Spec) -> Self {
        Self { spec, claims: Box::new(|_| {}), header: Box::new(|_| {}), name: None, receipt_bytes: None }
    }

    pub fn claims(mut self, f: impl Fn(&mut Map<String, Value>) + 'a) -> Self {
        self.claims = Box::new(f);
        self
    }

    pub fn header(mut self, f: impl Fn(&mut Map<String, Value>) + 'a) -> Self {
        self.header = Box::new(f);
        self
    }

    pub fn named(mut self, name: &str) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn receipt_bytes(mut self, bytes: Vec<u8>) -> Self {
        self.receipt_bytes = Some(bytes);
        self
    }

    pub fn finish(self, w: &World) -> Object {
        let canonical = serde_json::to_vec(&self.spec.receipt()).expect("receipt");
        let bytes = self.receipt_bytes.unwrap_or_else(|| canonical.clone());
        let mut claims = default_claims(self.spec, &bytes);
        (self.claims)(&mut claims);
        let mut header = default_header(&w.signer.kid);
        (self.header)(&mut header);
        let mut data = bytes;
        data.push(b'\n');
        data.extend(w.token(header, &claims).into_bytes());
        Object { name: self.name.unwrap_or_else(|| object_name(self.spec)), size: data.len() as u64, created: Some(self.spec.created), data }
    }
}

pub fn good(w: &World, spec: &Spec) -> Object {
    Build::new(spec).finish(w)
}

pub fn raw_object(name: &str, data: Vec<u8>, created: i64) -> Object {
    Object { name: name.into(), size: data.len() as u64, created: Some(created), data }
}


/// A running world: each submission is settled alone, one run per object, at its own creation time.
pub struct Sim {
    pub w: World,
    pub state: State,
}

impl Sim {
    pub fn new() -> Self {
        Self { w: World::new(), state: State::default() }
    }

    pub fn batch(&mut self, specs: &[Spec], now: i64) -> Vec<scoreboard_settle::settle::Verdict> {
        let objects: Vec<Object> = specs.iter().map(|s| good(&self.w, s)).collect();
        let report = self.w.run(&self.state, &objects, now);
        self.state = report.state;
        objects.iter().map(|o| report.verdicts[&o.name].clone()).collect()
    }

    pub fn submit(&mut self, spec: Spec) -> scoreboard_settle::settle::Verdict {
        let now = spec.created + 1;
        self.batch(&[spec], now).remove(0)
    }

    pub fn tick(&mut self, now: i64) -> Report {
        let report = self.w.run(&self.state, &[], now);
        self.state = report.state.clone();
        report
    }

    pub fn row(&self, repo: u64) -> Option<&scoreboard_settle::state::Row> {
        self.state.repos.get(&scoreboard_settle::state::repo_key(SECRET, &repo.to_string()))
    }

    pub fn credit(&self, repo: u64) -> u32 {
        self.row(repo).map_or(0, |r| r.credit)
    }
}
