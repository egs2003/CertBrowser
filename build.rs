fn main() {
    let sha = std::env::var("GITHUB_SHA").unwrap_or_default();
    println!("cargo:rustc-env=BUILD_ID={}", sha.chars().take(7).collect::<String>());
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    // "fluent-light": force light widgets until system-colour support (step 3).
    let cfg = slint_build::CompilerConfiguration::new().with_style("fluent-light".into());
    slint_build::compile_with_config("ui/main.slint", cfg).unwrap();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new().set_icon("assets/icon.ico").compile().unwrap();
    }
}
