use std::error::Error;
use std::time::Instant;

use ed25519_pokos::{
    Context, Seed, TRACE_COLS, TRACE_ROWS, deserialize_proof, gen_pokos, public_key,
    serialize_proof, verify_pokos,
};

fn main() -> Result<(), Box<dyn Error>> {
    let seed: Seed = [7_u8; 32];
    // A placeholder.  A deployment binds the proof to what it authorizes, for example a
    // hash of the post-quantum public key that takes over the account.
    let context: Context = [0_u8; 32];

    let proving_start = Instant::now();
    let proof = gen_pokos(&seed, context)?;
    let proving_time = proving_start.elapsed();

    let verification_start = Instant::now();
    let expected_key = public_key(&seed);
    verify_pokos(&proof, &expected_key, &context)?;
    let verification_time = verification_start.elapsed();

    let encoded = serialize_proof(&proof);
    let decoded = deserialize_proof(&encoded)?;
    verify_pokos(&decoded, &expected_key, &context)?;

    println!("commit_of_seed: {:02x?}", proof.statement.commit_of_seed);
    println!("public_key: {:02x?}", proof.statement.public_key);
    println!("context: {:02x?}", proof.statement.context);
    println!("proving_time_ms: {}", proving_time.as_millis());
    println!("verification_time_ms: {}", verification_time.as_millis());
    println!("air_trace_rows: {}", TRACE_ROWS);
    println!("air_trace_cols: {}", TRACE_COLS);
    println!("proof_bytes: {}", encoded.len());
    println!("verification: ok");

    Ok(())
}
