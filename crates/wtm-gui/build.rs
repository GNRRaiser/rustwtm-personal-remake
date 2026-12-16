//! Embeds the Kestrel icon and version information in the executable, and
//! on request the service and command line programs.

/// With `KESTREL_EMBED_DIR` naming a folder that holds built
/// `kestrel-service.exe` and `kestrel-cli.exe`, both are built into
/// kestrel.exe, which can then install all of Kestrel from one file (see
/// `install_here.rs`). `scripts\update.ps1` builds them first, then
/// kestrel.exe with this set.
fn embed() {
    println!("cargo:rerun-if-env-changed=KESTREL_EMBED_DIR");
    let dir = std::env::var_os("KESTREL_EMBED_DIR").map(std::path::PathBuf::from);
    let item = |name: &str, file: &str| {
        let path = dir.as_ref().map(|d| d.join(file)).filter(|p| p.is_file());
        match path {
            Some(path) => {
                println!("cargo:rerun-if-changed={}", path.display());
                format!(
                    "pub const {name}: Option<&[u8]> = Some(include_bytes!({:?}));\n",
                    path.display().to_string()
                )
            }
            None => format!("pub const {name}: Option<&[u8]> = None;\n"),
        }
    };
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let code = item("SERVICE", "kestrel-service.exe") + &item("CLI", "kestrel-cli.exe");
    std::fs::write(out.join("embedded.rs"), code).expect("writing embedded.rs");
}

fn main() {
    embed();
    println!("cargo:rerun-if-changed=../../assets/kestrel.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/kestrel.ico")
        .set("ProductName", "Kestrel")
        .set("FileDescription", "Kestrel process explorer")
        .set("CompanyName", "Personal build of RustWTM (OXOGNET OÜ)")
        .set(
            "LegalCopyright",
            "MIT licensed. See LICENSE for copyright notices. Maintained by OXOGNET OÜ, Estonia.",
        );
    res.compile().expect("embedding the Windows resources");
}
