use std::env;
use std::path::{Path, PathBuf};

fn main() {
    if env::var_os("CARGO_FEATURE_LIVE_CAPTURE").is_none() || !cfg!(windows) {
        return;
    }

    if let Some(lib_dir) = explicit_npcap_lib_dir() {
        println!("cargo:rustc-link-search=native={}", lib_dir.display());
        return;
    }

    panic!(
        "live-capture on Windows requires the Npcap SDK import library `wpcap.lib`.\n\
         Install the Npcap SDK, then set one of:\n\
         - NPCAP_SDK_DIR=C:\\path\\to\\npcap-sdk\n\
         - NPCAP_SDK_LIB=C:\\path\\to\\npcap-sdk\\Lib\\x64\n\
         Example in PowerShell:\n\
         $env:NPCAP_SDK_DIR='C:\\npcap-sdk'\n\
         cargo run --features live-capture -- interfaces"
    );
}

fn explicit_npcap_lib_dir() -> Option<PathBuf> {
    if let Some(dir) = env::var_os("NPCAP_SDK_LIB").map(PathBuf::from) {
        return has_wpcap_lib(&dir).then_some(dir);
    }

    let sdk_dir = env::var_os("NPCAP_SDK_DIR").map(PathBuf::from)?;
    let lib_dir = sdk_dir.join("Lib").join(msvc_arch_dir());
    has_wpcap_lib(&lib_dir).then_some(lib_dir)
}

fn msvc_arch_dir() -> &'static str {
    match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "Win32",
        _ => "x64",
    }
}

fn has_wpcap_lib(dir: &Path) -> bool {
    dir.join("wpcap.lib").is_file()
}
