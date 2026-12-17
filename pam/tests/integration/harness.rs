use std::fmt::Write;
use std::io::{ErrorKind, Write as _};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

pub fn pamtester(
    example: &str,
    service_lines: &[&str],
    user: Option<&str>,
    op: &str,
    stdin: &[u8],
) -> Output {
    require("bwrap", "bubblewrap");
    require("pamtester", "pamtester");
    let module = example_module_path(example);
    let test_dir = tempfile::tempdir().unwrap();
    let user = user.unwrap_or("user");
    let svc = "test";
    let mut contents = String::new();
    for line in service_lines {
        writeln!(contents, "{line} {}", module.display()).unwrap();
    }
    std::fs::write(test_dir.path().join(svc), contents).unwrap();
    let mut child = Command::new("bwrap")
        .args(["--bind", "/", "/"])
        .args(["--bind", &test_dir.path().to_string_lossy(), "/etc/pam.d"])
        .args(["--dev", "/dev"])
        .args(["pamtester", svc, user, op])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Write stdin and close it so the child sees EOF.
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

/// Panics with an install hint if `program` can't be found.
fn require(program: &str, package: &str) {
    let result = Command::new(program)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if let Err(e) = result {
        assert!(
            e.kind() != ErrorKind::NotFound,
            "`{program}` not found: integration tests require the `{package}` package: {e}"
        );
    }
}

fn example_module_path(name: &str) -> PathBuf {
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let release = (!cfg!(debug_assertions)).then_some("--release");
        let status = Command::new(cargo)
            .args(["build", "--examples", "--package", "pam-bindings"])
            .args(release)
            .status()
            .unwrap();
        assert!(status.success());
    });

    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("examples").join(format!("lib{name}.so")))
        .find(|path| path.is_file())
        .unwrap_or_else(|| {
            panic!(
                "could not find module {name} in an ancestor of {}",
                exe.display()
            )
        })
}
