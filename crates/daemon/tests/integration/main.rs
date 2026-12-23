//! Every integration test of this crate in one binary, so that it is linked once instead of
//! once per file (Issue #36). Each module is one former `tests/*.rs` file, unchanged apart
//! from its imports. Tests that change the process environment keep their own binaries.

use std::{env, path::PathBuf};

mod doctor;
mod live;
mod pdf_worker;
mod pull_connectors;
mod serve;

/// The daemon under test. `env!("CARGO_BIN_EXE_*")` would need the product's name in the source, so
/// the nearest directory above this test executable that holds the binary is used: `target/<profile>`,
/// however deep the Cargo version in use puts its test executables.
fn binary() -> PathBuf {
    let name = format!("{}{}", core_types::DAEMON_NAME, env::consts::EXE_SUFFIX);
    let test = env::current_exe().expect("test executable");
    test.ancestors()
        .skip(1)
        .map(|dir| dir.join(&name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("no {name} above {}", test.display()))
}
