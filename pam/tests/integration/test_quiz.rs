use crate::harness::pamtester;

#[test]
fn test_quiz_example_module() {
    let output = pamtester("quiz", &["auth required"], None, "authenticate", b"5\n");

    // Linux-PAM's conversation function prompts on stderr. Elsewhere, pamtester prompts on stdout,
    // using either its own conversation function, which adds a newline, or OpenPAM's.
    #[cfg(target_os = "linux")]
    let (expected_stdout, expected_stderr) =
        (["pamtester: successfully authenticated\n"], "2 + 3 = ");
    #[cfg(not(target_os = "linux"))]
    let (expected_stdout, expected_stderr) = (
        [
            "2 + 3 = \npamtester: successfully authenticated\n",
            "2 + 3 = pamtester: successfully authenticated\n",
        ],
        "",
    );
    let actual_stdout = String::from_utf8_lossy(&output.stdout);
    let actual_stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        output.status.success(),
        "stdout: {actual_stdout} stderr: {actual_stderr}"
    );
    assert!(
        expected_stdout.contains(&actual_stdout.as_ref()),
        "stdout: {actual_stdout} stderr: {actual_stderr}"
    );
    assert_eq!(expected_stderr, actual_stderr);
}
