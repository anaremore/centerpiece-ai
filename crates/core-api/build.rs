//! Re-embeds the web app when its build output changes; the derive only tracks files it already saw.

fn main() {
    println!("cargo:rerun-if-changed=../../apps/web/dist");
}
