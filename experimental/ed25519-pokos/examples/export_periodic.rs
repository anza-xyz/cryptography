//! Writes the compact periodic columns to the file named by the first argument.

fn main() -> std::io::Result<()> {
    let path = std::env::args()
        .nth(1)
        .expect("usage: export_periodic <path>");
    let bytes = ed25519_pokos::export_periodic_columns();
    std::fs::write(&path, &bytes)?;
    println!("wrote {} bytes to {path}", bytes.len());
    Ok(())
}
