//! Embeds the Kestrel icon and version information in the executable.

fn main() {
    println!("cargo:rerun-if-changed=../../assets/kestrel.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/kestrel.ico")
        .set("ProductName", "Kestrel")
        .set("FileDescription", "Kestrel command-line task manager")
        .set("CompanyName", "Personal build of RustWTM (OXOGNET OÜ)")
        .set(
            "LegalCopyright",
            "MIT licensed. See LICENSE for copyright notices. Maintained by OXOGNET OÜ, Estonia.",
        );
    res.compile().expect("embedding the Windows resources");
}
