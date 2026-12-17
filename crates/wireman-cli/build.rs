//! Windows only: embed the app icon and version info into the executable.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    println!("cargo:rerun-if-changed=../../assets/icons/wireman.ico");
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/icons/wireman.ico")
        .set("FileDescription", "Wireman command-line tool")
        .set("ProductName", "Wireman")
        .set("CompanyName", "optimumsage")
        .set("LegalCopyright", "Copyright (c) optimumsage. PolyForm Noncommercial 1.0.0");
    if let Err(e) = res.compile() {
        // Never fail the build over resources (e.g. no windres when cross-compiling).
        println!("cargo:warning=could not embed Windows resources: {e}");
    }
}
