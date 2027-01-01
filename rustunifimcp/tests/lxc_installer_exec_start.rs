//! The unit `packaging/lxc/install.sh` renders must hand the binary a command
//! line it can parse (#239).

use std::path::Path;
use std::process::Command;

#[test]
fn the_lxc_installer_renders_an_exec_start_the_binary_parses() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let installer =
        std::fs::read_to_string(root.join("packaging/lxc/install.sh")).expect("read install.sh");

    // Run the installer's own substitution, writing to stdout instead of /etc.
    let start = installer
        .find("sed -e")
        .expect("install.sh renders with sed");
    let end = start
        + installer[start..]
            .find(" > /etc/systemd/system/")
            .expect("sed output is redirected to the unit");
    let rendered = Command::new("sh")
        .arg("-c")
        .arg(&installer[start..end])
        .env("unifimcp_hostname", "unifi.example.org")
        .env("unifimcp_ip", "192.0.2.10")
        .current_dir(root)
        .output()
        .expect("run sed");
    assert!(rendered.status.success(), "sed failed: {rendered:?}");
    let unit = String::from_utf8(rendered.stdout).expect("utf-8 unit");

    let exec_start = unit
        .split_once("ExecStart=")
        .and_then(|(_, rest)| rest.split_once("\nRestart="))
        .expect("unit has ExecStart followed by Restart")
        .0;
    // An empty directory stands in for the host paths, so the server stops at
    // its first missing file instead of serving.
    let empty = tempfile::tempdir().expect("tempdir");
    let empty_path = empty.path().to_str().expect("utf-8 path");
    let args: Vec<String> = exec_start
        .split_whitespace()
        .filter(|word| *word != "\\")
        .skip(1)
        .map(|word| {
            word.replace("/etc/unifimcp", empty_path)
                .replace("/var/lib/unifimcp", empty_path)
        })
        .collect();

    let output = Command::new(env!("CARGO_BIN_EXE_rustunifimcp"))
        .args(&args)
        .output()
        .expect("spawn rustunifimcp");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        !stderr.contains("unrecognized subcommand") && !stderr.contains("unexpected argument"),
        "the rendered ExecStart does not parse:\n{stderr}"
    );
    for flag_and_value in [
        ["--allowed-host", "unifi.example.org"],
        ["--allowed-host", "192.0.2.10"],
        ["--allowed-origin", "https://unifi.example.org"],
        ["--allowed-origin", "https://192.0.2.10"],
    ] {
        assert!(
            args.windows(2).any(|pair| pair == flag_and_value),
            "missing {flag_and_value:?} in {args:?}"
        );
    }
}
