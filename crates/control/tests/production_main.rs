#![cfg(target_os = "linux")]

use std::process::Command;

#[test]
fn fixed_internal_modes_reject_non_root_before_using_configuration() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for mode in [
        "--render-install",
        "--settings-apply",
        "--settings-rollback",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_bearnet-control"))
            .arg(mode)
            .env("BEARNET_CONTROL_CONFIG", "/tmp/arbitrary-control.toml")
            .env("BEARNET_OPERATION_ID", "not-a-uuid")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "mode {mode}");
        assert!(String::from_utf8(output.stderr)
            .unwrap()
            .contains("permissions"));
    }
}

#[test]
fn internal_modes_accept_no_free_form_paths_or_request_fields() {
    for mode in [
        "--render-install",
        "--settings-apply",
        "--settings-rollback",
    ] {
        for extra in ["/tmp/control.toml", "--operation-id"] {
            let output = Command::new(env!("CARGO_BIN_EXE_bearnet-control"))
                .args([mode, extra])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(2));
            assert!(String::from_utf8(output.stderr).unwrap().contains("usage:"));
        }
    }
}
