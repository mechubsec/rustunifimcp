//! Every `--flag` in a docs `ExecStart=` example must exist in the binary's
//! `--help`; a removed flag in a copied drop-in stops the service starting
//! (rustunifimcp#213).

use std::process::Command;

#[test]
fn execstart_flags_in_docs_exist_in_help() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let help = Command::new(env!("CARGO_BIN_EXE_rustunifimcp"))
        .arg("--help")
        .output()
        .expect("run --help");
    let help = String::from_utf8_lossy(&help.stdout).into_owned();
    for doc in ["docs/HOW-TO-SETUP-LXC.md"] {
        let text = std::fs::read_to_string(root.join(doc)).expect("read doc");
        let mut in_exec = false;
        for line in text.lines() {
            if line.starts_with("ExecStart=/") {
                in_exec = true;
            }
            if !in_exec {
                continue;
            }
            for flag in line
                .split_whitespace()
                .filter(|word| word.starts_with("--"))
            {
                assert!(help.contains(flag), "{doc}: `{flag}` is not in --help");
            }
            in_exec = line.trim_end().ends_with('\\');
        }
    }
}
