use std::env;
use std::fs;
use std::path::PathBuf;

use serde::Deserialize;

#[derive(Deserialize)]
struct BrandFile {
    brand: BrandSection,
}

#[derive(Deserialize)]
struct BrandSection {
    display_name: String,
    slug: String,
    daemon_name: String,
    cli_alias: String,
    env_prefix: String,
    bundle_id: String,
    default_domain: String,
    tagline: String,
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let brand_path = manifest_dir.join("..").join("..").join("brand.toml");

    println!("cargo:rerun-if-changed={}", brand_path.display());

    let raw = fs::read_to_string(&brand_path).unwrap_or_else(|err| {
        panic!(
            "failed to read brand configuration at {}: {err}",
            brand_path.display()
        )
    });

    let parsed: BrandFile = toml::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "failed to parse brand configuration at {}: {err}",
            brand_path.display()
        )
    });

    let b = parsed.brand;
    let generated = format!(
        "/// Human-facing application display name loaded from `brand.toml`.\n\
         pub const APP_NAME: &str = {display_name:?};\n\
         /// URL/filesystem-safe slug loaded from `brand.toml`.\n\
         pub const SLUG: &str = {slug:?};\n\
         /// Daemon binary name loaded from `brand.toml`.\n\
         pub const DAEMON_NAME: &str = {daemon_name:?};\n\
         /// CLI alias loaded from `brand.toml`.\n\
         pub const CLI_ALIAS: &str = {cli_alias:?};\n\
         /// Environment variable prefix loaded from `brand.toml`.\n\
         pub const ENV_PREFIX: &str = {env_prefix:?};\n\
         /// Reverse-DNS bundle identifier loaded from `brand.toml`.\n\
         pub const BUNDLE_ID: &str = {bundle_id:?};\n\
         /// Default local domain loaded from `brand.toml`.\n\
         pub const DEFAULT_DOMAIN: &str = {default_domain:?};\n\
         /// Product tagline loaded from `brand.toml`.\n\
         pub const TAGLINE: &str = {tagline:?};\n",
        display_name = b.display_name,
        slug = b.slug,
        daemon_name = b.daemon_name,
        cli_alias = b.cli_alias,
        env_prefix = b.env_prefix,
        bundle_id = b.bundle_id,
        default_domain = b.default_domain,
        tagline = b.tagline,
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("brand_generated.rs"), generated)
        .expect("failed to write generated brand constants");
}
