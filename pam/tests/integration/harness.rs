use std::env::consts::{DLL_PREFIX, DLL_SUFFIX};
use std::fmt::Write;
use std::io::{ErrorKind, Write as _};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

#[cfg(target_os = "linux")]
use bubblewrap::pamtester_command;
#[cfg(not(target_os = "linux"))]
use system::pamtester_command;

pub fn pamtester(
    example: &str,
    service_lines: &[&str],
    user: Option<&str>,
    op: &str,
    stdin: &[u8],
) -> Output {
    pamtester_with_args(example, &[], service_lines, user, op, stdin)
}

/// Like [`pamtester`], but passes `module_args` to the example module.
pub fn pamtester_with_args(
    example: &str,
    module_args: &[&str],
    service_lines: &[&str],
    user: Option<&str>,
    op: &str,
    stdin: &[u8],
) -> Output {
    require("pamtester", "pamtester");
    let module = example_module_path(example);
    let user = user.unwrap_or("user");
    let mut contents = String::new();
    for line in service_lines {
        write!(contents, "{line} {}", module.display()).unwrap();
        for arg in module_args {
            write!(contents, " {arg}").unwrap();
        }
        writeln!(contents).unwrap();
    }
    let (mut command, _service) = pamtester_command(&contents);
    let mut child = command
        .args([user, op])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Write stdin and close it so the child sees EOF.
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

/// Runs `pamtester` in a sandbox with its own `/etc/pam.d`.
#[cfg(target_os = "linux")]
mod bubblewrap {
    use super::require;
    use std::process::Command;

    /// Returns a command that lacks only the user and operation, and the directory it depends on.
    pub fn pamtester_command(contents: &str) -> (Command, tempfile::TempDir) {
        require("bwrap", "bubblewrap");
        let test_dir = tempfile::tempdir().unwrap();
        let svc = "test";
        std::fs::write(test_dir.path().join(svc), contents).unwrap();
        let mut command = Command::new("bwrap");
        command
            .args(["--bind", "/", "/"])
            .args(["--bind", &test_dir.path().to_string_lossy(), "/etc/pam.d"])
            .args(["--dev", "/dev"])
            .args(["pamtester", svc]);
        (command, test_dir)
    }
}

/// Runs `pamtester` against the system's own `/etc/pam.d`, for platforms without bubblewrap.
#[cfg(not(target_os = "linux"))]
mod system {
    use std::fs::OpenOptions;
    use std::io::{Error, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const OPT_IN: &str = "PAM_RS_TEST_SYSTEM_PAM";

    /// Returns a command that lacks only the user and operation, and the service it depends on.
    pub fn pamtester_command(contents: &str) -> (Command, ServiceFile) {
        let service = ServiceFile::new(contents);
        let mut command = Command::new("pamtester");
        command.arg(&service.name);
        // Detach from the terminal, or OpenPAM would prompt there rather than read stdin.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(Error::last_os_error());
                }
                Ok(())
            });
        }
        (command, service)
    }

    /// A uniquely named service in `/etc/pam.d` that is removed when dropped.
    pub struct ServiceFile {
        name: String,
        path: PathBuf,
    }

    impl ServiceFile {
        fn new(contents: &str) -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);

            assert!(
                std::env::var_os(OPT_IN).is_some_and(|value| value == "1")
                    && unsafe { libc::geteuid() } == 0,
                "integration tests on this platform write to /etc/pam.d: \
                 run them as root with {OPT_IN}=1"
            );

            let name = format!(
                "pam-rs-test-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let path = PathBuf::from("/etc/pam.d").join(&name);
            // Never overwrite an existing service, nor let anyone else write to this one.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&path)
                .unwrap_or_else(|e| panic!("failed to create {}: {e}", path.display()));
            let service = Self { name, path };
            file.write_all(contents.as_bytes()).unwrap();
            service
        }
    }

    impl Drop for ServiceFile {
        fn drop(&mut self) {
            if let Err(e) = std::fs::remove_file(&self.path) {
                eprintln!("failed to remove {}: {e}", self.path.display());
            }
        }
    }

    #[test]
    fn service_file_removed_on_panic() {
        let mut path = PathBuf::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let service = ServiceFile::new("");
            path.clone_from(&service.path);
            assert!(path.exists());
            panic!("intentional");
        }));

        assert!(result.is_err());
        assert!(path.is_absolute(), "the service was never created");
        assert!(!path.exists());
    }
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
        .map(|dir| {
            dir.join("examples")
                .join(format!("{DLL_PREFIX}{name}{DLL_SUFFIX}"))
        })
        .find(|path| path.is_file())
        .unwrap_or_else(|| {
            panic!(
                "could not find module {name} in an ancestor of {}",
                exe.display()
            )
        })
}
