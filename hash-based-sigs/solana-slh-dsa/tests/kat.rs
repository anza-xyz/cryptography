//! NIST ACVP known-answer tests for FIPS 205 (keyGen, sigGen, sigVer).
//!
//! Vectors come from <https://github.com/usnistgov/ACVP-Server> and are downloaded on first use
//! into `tests/kat/data` (git-ignored). A download failure fails the test.

use serde_json::Value;
use solana_slh_dsa::*;
use std::path::PathBuf;
use std::process::Command;

const BASE: &str = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files";

fn load(op: &str, kind: &str) -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/kat/data");
    std::fs::create_dir_all(&dir).unwrap();
    let name = format!("SLH-DSA-{op}-FIPS205-{kind}.json");
    let path = dir.join(&name);
    if !path.exists() {
        let tmp = dir.join(format!("{name}.{}.part", std::process::id()));
        let url = format!("{BASE}/SLH-DSA-{op}-FIPS205/{kind}.json");
        let ok = Command::new("curl").args(["-sfL", "-o"]).arg(&tmp).arg(&url).status().is_ok_and(|s| s.success());
        assert!(ok, "failed to download {url}");
        std::fs::rename(&tmp, &path).unwrap();
    }
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn hx(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))).unwrap()
}

macro_rules! dispatch {
    ($name:expr, $P:ident => $body:expr) => {
        match $name {
            "SLH-DSA-SHA2-128s" => {
                type $P = Sha2_128s;
                $body
            }
            "SLH-DSA-SHA2-128f" => {
                type $P = Sha2_128f;
                $body
            }
            "SLH-DSA-SHA2-192s" => {
                type $P = Sha2_192s;
                $body
            }
            "SLH-DSA-SHA2-192f" => {
                type $P = Sha2_192f;
                $body
            }
            "SLH-DSA-SHA2-256s" => {
                type $P = Sha2_256s;
                $body
            }
            "SLH-DSA-SHA2-256f" => {
                type $P = Sha2_256f;
                $body
            }
            "SLH-DSA-SHAKE-128s" => {
                type $P = Shake_128s;
                $body
            }
            "SLH-DSA-SHAKE-128f" => {
                type $P = Shake_128f;
                $body
            }
            "SLH-DSA-SHAKE-192s" => {
                type $P = Shake_192s;
                $body
            }
            "SLH-DSA-SHAKE-192f" => {
                type $P = Shake_192f;
                $body
            }
            "SLH-DSA-SHAKE-256s" => {
                type $P = Shake_256s;
                $body
            }
            "SLH-DSA-SHAKE-256f" => {
                type $P = Shake_256f;
                $body
            }
            other => panic!("unknown parameter set {other}"),
        }
    };
}

fn results<'a>(expected: &'a Value, tg_id: &Value) -> &'a Vec<Value> {
    expected["testGroups"].as_array().unwrap().iter().find(|g| g["tgId"] == *tg_id).unwrap()["tests"]
        .as_array()
        .unwrap()
}

fn ph(group: &Value, test: &Value) -> PreHash {
    PreHash::from_name(test["hashAlg"].as_str().unwrap()).unwrap_or_else(|| panic!("hash alg in {group}"))
}

#[test]
fn keygen() {
    let (prompt, expected) = (load("keyGen", "prompt"), load("keyGen", "expectedResults"));
    let mut n = 0;
    for g in prompt["testGroups"].as_array().unwrap() {
        let name = g["parameterSet"].as_str().unwrap();
        let exp = results(&expected, &g["tgId"]);
        for (t, e) in g["tests"].as_array().unwrap().iter().zip(exp) {
            assert_eq!(t["tcId"], e["tcId"]);
            dispatch!(name, P => {
                let (sk, pk) = keygen_from_seeds::<P>(&hx(t, "skSeed"), &hx(t, "skPrf"), &hx(t, "pkSeed")).unwrap();
                assert_eq!(sk.as_bytes(), hx(e, "sk"), "{name} tc {}", t["tcId"]);
                assert_eq!(pk.as_bytes(), hx(e, "pk"), "{name} tc {}", t["tcId"]);
            });
            n += 1;
        }
    }
    assert_eq!(n, 120);
}

#[test]
fn siggen() {
    let (prompt, expected) = (load("sigGen", "prompt"), load("sigGen", "expectedResults"));
    let mut n = 0;
    for g in prompt["testGroups"].as_array().unwrap() {
        let name = g["parameterSet"].as_str().unwrap();
        let internal = g["signatureInterface"] == "internal";
        let prehash = g["preHash"] == "preHash";
        let deterministic = g["deterministic"].as_bool().unwrap();
        let exp = results(&expected, &g["tgId"]);
        for (t, e) in g["tests"].as_array().unwrap().iter().zip(exp) {
            assert_eq!(t["tcId"], e["tcId"]);
            let rnd = (!deterministic).then(|| hx(t, "additionalRandomness"));
            let rnd = rnd.as_deref();
            let (sk, msg) = (hx(t, "sk"), hx(t, "message"));
            dispatch!(name, P => {
                let sk = SigningKey::<P>::from_bytes(&sk).unwrap();
                let sig = if internal {
                    sk.sign_internal(&msg, rnd).unwrap()
                } else if prehash {
                    sk.sign_prehash(&msg, &hx(t, "context"), ph(g, t), rnd).unwrap()
                } else {
                    sk.sign_with_randomness_mt(&msg, &hx(t, "context"), rnd, 0).unwrap()
                };
                assert!(sig == hx(e, "signature"), "{name} tgId {} tc {}", g["tgId"], t["tcId"]);
            });
            n += 1;
        }
    }
    assert!(n > 500, "only {n} sigGen vectors ran");
}

#[test]
fn sigver() {
    let (prompt, expected) = (load("sigVer", "prompt"), load("sigVer", "expectedResults"));
    let mut n = 0;
    for g in prompt["testGroups"].as_array().unwrap() {
        let name = g["parameterSet"].as_str().unwrap();
        let internal = g["signatureInterface"] == "internal";
        let prehash = g["preHash"] == "preHash";
        let exp = results(&expected, &g["tgId"]);
        for (t, e) in g["tests"].as_array().unwrap().iter().zip(exp) {
            assert_eq!(t["tcId"], e["tcId"]);
            let want = e["testPassed"].as_bool().unwrap();
            let (pk, msg, sig) = (hx(t, "pk"), hx(t, "message"), hx(t, "signature"));
            dispatch!(name, P => {
                // Wrong-length keys must be rejected, not just fail verification.
                let got = match VerifyingKey::<P>::from_bytes(&pk) {
                    Err(_) => false,
                    Ok(vk) if internal => vk.verify_internal(&msg, &sig),
                    Ok(vk) if prehash => vk.verify_prehash(&msg, &hx(t, "context"), ph(g, t), &sig),
                    Ok(vk) => vk.verify(&msg, &hx(t, "context"), &sig),
                };
                assert_eq!(got, want, "{name} tgId {} tc {}", g["tgId"], t["tcId"]);
            });
            n += 1;
        }
    }
    assert_eq!(n, 504);
}
