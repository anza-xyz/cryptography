//! Fetches mldsa-native at a pinned commit and builds its three parameter sets, with the native
//! arithmetic and Keccak backends, into one static library.

use std::{env, fs, path::PathBuf, process::Command};

const REPO: &str = "https://github.com/pq-code-package/mldsa-native.git";
const COMMIT: &str = "a315a49bcb10ce118b9eeeac2a43cbca1c38a286";

/// One translation unit holding all three parameter sets (the upstream "monolithic multilevel"
/// build).
const ALL_C: &str = r#"
#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#undef MLD_CONFIG_PARAMETER_SET

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#undef MLD_CONFIG_PARAMETER_SET

#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
"#;

fn git(dir: &PathBuf, args: &[&str]) {
    let ok = Command::new("git").arg("-C").arg(dir).args(args).status().is_ok_and(|s| s.success());
    assert!(ok, "git {args:?} failed");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let src = out.join("mldsa-native");
    if !src.join("mldsa/mldsa_native.c").exists() {
        let _ = fs::remove_dir_all(&src);
        fs::create_dir_all(&src).unwrap();
        git(&src, &["init", "-q"]);
        git(&src, &["fetch", "-q", "--depth", "1", REPO, COMMIT]);
        git(&src, &["checkout", "-q", "FETCH_HEAD"]);
    }
    let all_c = out.join("mldsa_native_all.c");
    fs::write(&all_c, ALL_C).unwrap();

    let mut build = cc::Build::new();
    build
        .include(src.join("mldsa"))
        .define("MLD_CONFIG_MULTILEVEL_BUILD", None)
        .define("MLD_CONFIG_USE_NATIVE_BACKEND_ARITH", None)
        .define("MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202", None)
        .define("MLD_CONFIG_NO_RANDOMIZED_API", None)
        .opt_level(3)
        .warnings(false);
    match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => {
            build.flag_if_supported("-march=armv8.4-a+sha3");
        }
        "x86_64" => {
            build.flag_if_supported("-march=native");
        }
        _ => {}
    }
    let mut asm = build.clone();
    build.file(&all_c).compile("mldsa_native_c");
    asm.define("MLD_CONFIG_MULTILEVEL_WITH_SHARED", None)
        .file(src.join("mldsa/mldsa_native_asm.S"))
        .compile("mldsa_native_asm");
}
