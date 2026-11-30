fn main() {
    // "fluent-light": force light widgets until system-colour support (step 3).
    let cfg = slint_build::CompilerConfiguration::new().with_style("fluent-light".into());
    slint_build::compile_with_config("ui/main.slint", cfg).unwrap();
}
