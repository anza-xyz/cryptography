//! NIST ACVP known-answer tests for FIPS 204 (keyGen, sigGen, sigVer).
//!
//! Vectors come from <https://github.com/usnistgov/ACVP-Server> and are downloaded on first use
//! into `tests/kat/data` (git-ignored). A download failure fails the test.
//!
//! The pre-hash (HashML-DSA) and external-mu groups are skipped: the crate does not implement
//! those interfaces.

use {
    serde_json::Value,
    sha2::{Digest, Sha256},
    solana_ml_dsa::*,
    std::{path::PathBuf, process::Command},
};

/// ACVP-Server commit the vectors are taken from. Files are checked against `SHA256` below, so a
/// changed or tampered download fails instead of silently changing what is tested.
const COMMIT: &str = "c719d09ba78c58c8a2083f0967c23fafb2e088bc";
const BASE: &str = "https://raw.githubusercontent.com/usnistgov/ACVP-Server";
const SHA256: [(&str, &str); 6] = [
    ("keyGen-expectedResults", "2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85"),
    ("keyGen-prompt", "e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953"),
    ("sigGen-expectedResults", "17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261"),
    ("sigGen-prompt", "ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6"),
    ("sigVer-expectedResults", "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013"),
    ("sigVer-prompt", "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb"),
];

fn load(op: &str, kind: &str) -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/kat/data");
    std::fs::create_dir_all(&dir).unwrap();
    let name = format!("ML-DSA-{op}-FIPS204-{kind}.json");
    let path = dir.join(&name);
    if !path.exists() {
        let tmp = dir.join(format!("{name}.{}.part", std::process::id()));
        let url = format!("{BASE}/{COMMIT}/gen-val/json-files/ML-DSA-{op}-FIPS204/{kind}.json");
        let ok = Command::new("curl").args(["-sfL", "-o"]).arg(&tmp).arg(&url).status().is_ok_and(|s| s.success());
        assert!(ok, "failed to download {url}");
        std::fs::rename(&tmp, &path).unwrap();
    }
    let bytes = std::fs::read(path).unwrap();
    let want = SHA256.iter().find(|(k, _)| *k == format!("{op}-{kind}")).unwrap().1;
    assert_eq!(hex::encode(Sha256::digest(&bytes)), want, "{name} does not match the pinned vectors; delete it");
    serde_json::from_slice(&bytes).unwrap()
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))).unwrap()
}

/// Runs `$body` with `$P` bound to the parameter set called `$name`.
macro_rules! dispatch {
    ($name:expr, $P:ident => $body:expr) => {
        match $name {
            "ML-DSA-44" => {
                type $P = MlDsa44;
                $body
            }
            "ML-DSA-65" => {
                type $P = MlDsa65;
                $body
            }
            "ML-DSA-87" => {
                type $P = MlDsa87;
                $body
            }
            other => panic!("unknown parameter set {other}"),
        }
    };
}

/// The prompt groups paired with their expected results, test by test.
fn cases(op: &str) -> Vec<(Value, Vec<(Value, Value)>)> {
    let (prompt, expected) = (load(op, "prompt"), load(op, "expectedResults"));
    let expected = expected["testGroups"].as_array().unwrap();
    prompt["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| {
            let results = expected.iter().find(|e| e["tgId"] == group["tgId"]).unwrap();
            let tests = group["tests"].as_array().unwrap().iter().cloned();
            let results = results["tests"].as_array().unwrap().iter().cloned();
            let pairs: Vec<_> = tests.zip(results).collect();
            assert!(pairs.iter().all(|(t, r)| t["tcId"] == r["tcId"]));
            (group.clone(), pairs)
        })
        .collect()
}

/// Whether the group exercises an interface this crate implements, and if so whether it is the
/// external one.
fn interface(group: &Value) -> Option<bool> {
    match group["signatureInterface"].as_str().unwrap() {
        "external" => (group["preHash"] == "pure").then_some(true),
        "internal" => (group["externalMu"] == false).then_some(false),
        other => panic!("unknown interface {other}"),
    }
}

#[test]
fn keygen() {
    let mut count = 0;
    for (group, tests) in cases("keyGen") {
        for (test, want) in tests {
            dispatch!(group["parameterSet"].as_str().unwrap(), P => {
                let seed = hx(&test, "seed").try_into().unwrap();
                let (sk, vk_bytes) = SigningKey::<P>::generate(&seed);
                assert_eq!(vk_bytes.as_slice(), hx(&want, "pk"), "tcId {}", test["tcId"]);
                assert_eq!(sk.to_bytes().as_slice(), hx(&want, "sk"), "tcId {}", test["tcId"]);
                let (sk_bytes, vk_bytes) = SigningKey::<P>::generate_encoded(&seed);
                assert_eq!(vk_bytes.as_slice(), hx(&want, "pk"));
                assert_eq!(sk_bytes.as_slice(), hx(&want, "sk"));
                // Decoding and re-deriving give the same keys.
                let sk = SigningKey::<P>::from_bytes(&sk.to_bytes()).unwrap();
                assert_eq!(sk.to_bytes().as_slice(), hx(&want, "sk"));
                assert_eq!(sk.verifying_key().to_bytes().as_slice(), hx(&want, "pk"));
            });
            count += 1;
        }
    }
    assert_eq!(count, 75);
}

#[test]
fn siggen() {
    let mut count = 0;
    for (group, tests) in cases("sigGen") {
        let Some(external) = interface(&group) else { continue };
        for (test, want) in tests {
            dispatch!(group["parameterSet"].as_str().unwrap(), P => {
                let sk = SigningKey::<P>::from_bytes(&hx(&test, "sk").try_into().unwrap()).unwrap();
                let rnd = if group["deterministic"] == true { [0; 32] } else { hx(&test, "rnd").try_into().unwrap() };
                let message = hx(&test, "message");
                let signature = if external {
                    sk.sign(&message, &hx(&test, "context"), &rnd).unwrap()
                } else {
                    sk.sign_internal(&message, &rnd)
                };
                assert_eq!(signature.as_slice(), hx(&want, "signature"), "tcId {}", test["tcId"]);
            });
            count += 1;
        }
    }
    assert_eq!(count, 180);
}

#[test]
fn sigver() {
    let (mut count, mut rejected) = (0, 0);
    for (group, tests) in cases("sigVer") {
        let Some(external) = interface(&group) else { continue };
        for (test, want) in tests {
            dispatch!(group["parameterSet"].as_str().unwrap(), P => {
                let vk = VerifyingKey::<P>::from_bytes(&hx(&test, "pk").try_into().unwrap());
                let message = hx(&test, "message");
                // A signature of the wrong length is invalid by definition.
                let result = match hx(&test, "signature").try_into() {
                    Ok(signature) if external => vk.verify(&message, &hx(&test, "context"), &signature),
                    Ok(signature) => vk.verify_internal(&message, &signature),
                    Err(_) => Err(Error::InvalidSignature),
                };
                let passed = want["testPassed"].as_bool().unwrap();
                assert_eq!(result.is_ok(), passed, "tcId {}", test["tcId"]);
                rejected += usize::from(!passed);
            });
            count += 1;
        }
    }
    assert_eq!(count, 90);
    assert!(rejected > 20, "only {rejected} negative cases");
}
