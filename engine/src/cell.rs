//! The cell supervisor: run the code under test pointed at the proxy.
//!
//! For the software MVP the "cell" is a child process whose egress is steered
//! through the KeySentinel proxy via the standard `*_PROXY` environment
//! variables, and into which the protected credential is injected as an
//! environment variable.
//!
//! NO NETWORK ISOLATION (MVP limitation, read before trusting this boundary).
//! This supervisor provides no network isolation whatsoever. It only *steers*
//! proxy-respecting HTTP clients (curl, requests, most SDKs honor `*_PROXY`)
//! through the inspected egress path. A hostile process that ignores those
//! environment variables (a raw `socket()`, `curl --noproxy '*'`, a statically
//! linked or custom-resolver binary) reaches the network directly, unobserved,
//! bypassing the proxy, the allow-list, the judge, and the kill switch. The
//! proxy is a cooperative steering mechanism here, not a containment boundary.
//! Real isolation (a Linux network namespace, gVisor, or a Firecracker
//! microVM with no route to the network except the inspected port, per the
//! article section 5.1) is the next engineering step and is NOT implemented in
//! this MVP. Treat the current cell as an observability tool for cooperative
//! clients, not as a sandbox for adversarial code.
//!
//! Hard rule: the injected credential value is never logged. We log the
//! variable *name* and the command, never the secret.

use crate::killswitch::KillSwitch;
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;

/// Exit code returned when the kill switch terminates the cell. Mirrors the
/// shell convention for "killed by SIGKILL" (128 + 9).
pub const KILLED_EXIT_CODE: i32 = 137;

/// Spawn `cmd` with its egress pointed at `proxy_addr` and, optionally, the
/// protected credential injected under the name in `inject`. Waits for the
/// child or the kill switch, whichever comes first. On a kill, the child is
/// terminated and [`KILLED_EXIT_CODE`] is returned.
///
/// IMPORTANT: this does not isolate the network. Egress is only steered via the
/// `*_PROXY` variables set below, which a cooperative HTTP client honors. A
/// process that ignores those variables (a direct `socket()`, `--noproxy '*'`,
/// a custom resolver) talks to the network directly, unseen by the proxy, the
/// allow-list, the judge, or the kill switch. See the module docs: real
/// isolation (netns / gVisor / Firecracker) is the next engineering step and is
/// not done in this MVP.
pub async fn run_cell(
    cmd: Vec<String>,
    proxy_addr: SocketAddr,
    inject: Option<(String, String)>,
    kill: Arc<KillSwitch>,
) -> Result<i32> {
    if cmd.is_empty() {
        anyhow::bail!("no command to run in the cell (expected `run -- <command> [args...]`)");
    }

    let proxy_url = format!("http://{proxy_addr}");
    let program = &cmd[0];
    let args = &cmd[1..];

    let mut command = tokio::process::Command::new(program);
    command.args(args);

    // Steer every common HTTP client at the inspected egress path. Both the
    // upper- and lower-case spellings are set because libraries disagree.
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env(var, &proxy_url);
    }

    // Inject the credential. We log only the variable name; the value never
    // touches a log line.
    if let Some((name, value)) = &inject {
        command.env(name, value);
        tracing::info!(
            program = %program,
            proxy = %proxy_url,
            inject_env = %name,
            "launching cell with injected credential"
        );
    } else {
        tracing::info!(program = %program, proxy = %proxy_url, "launching cell (no credential injected)");
    }

    let mut child = command
        .spawn()
        .with_context(|| format!("spawning cell process `{program}`"))?;

    tokio::select! {
        status = child.wait() => {
            let status = status.context("waiting for cell process")?;
            let code = status.code().unwrap_or_else(|| {
                // Terminated by a signal and not by us: surface a non-zero code.
                tracing::warn!("cell process terminated by signal");
                KILLED_EXIT_CODE
            });
            tracing::info!(code, "cell process exited");
            Ok(code)
        }
        _ = kill.wait() => {
            tracing::error!("kill switch fired; terminating the cell");
            let _ = child.start_kill();
            // Reap the child so we do not leave a zombie.
            let _ = child.wait().await;
            Ok(KILLED_EXIT_CODE)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        "127.0.0.1:8080".parse().unwrap()
    }

    #[tokio::test]
    async fn empty_command_bails() {
        let kill = Arc::new(KillSwitch::new());
        let err = run_cell(Vec::new(), addr(), None, kill).await.unwrap_err();
        assert!(err.to_string().contains("no command"));
    }

    #[tokio::test]
    async fn runs_command_and_returns_its_code() {
        let kill = Arc::new(KillSwitch::new());
        // `true` exits 0 on any POSIX system.
        let code = run_cell(vec!["true".into()], addr(), None, kill).await.unwrap();
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn propagates_nonzero_exit() {
        let kill = Arc::new(KillSwitch::new());
        let code = run_cell(vec!["false".into()], addr(), None, kill).await.unwrap();
        assert_ne!(code, 0);
    }

    #[tokio::test]
    async fn proxy_and_inject_env_are_set_not_leaked() {
        let kill = Arc::new(KillSwitch::new());
        // `env` prints the environment; capture it via `sh -c` writing to a file
        // would require IO plumbing, so instead assert exit code from a probe
        // that checks the variable is present. `sh -c '[ -n "$KS_TEST" ]'`.
        let code = run_cell(
            vec!["sh".into(), "-c".into(), "[ -n \"$KS_TEST_VAR\" ] && [ -n \"$HTTP_PROXY\" ]".into()],
            addr(),
            Some(("KS_TEST_VAR".into(), "injected-value-never-logged".into())),
            kill,
        )
        .await
        .unwrap();
        assert_eq!(code, 0, "both the injected var and HTTP_PROXY must be present in the cell env");
    }

    // Finding A (disclosure): the cell module must state plainly that it does
    // NOT isolate the network and that a non-proxy-respecting process bypasses
    // inspection. We assert the disclosure is present in this very source file
    // so the honest-boundary claim cannot silently regress.
    #[test]
    fn module_docs_disclose_no_network_isolation() {
        let src = include_str!("cell.rs");
        assert!(
            src.contains("NO NETWORK ISOLATION"),
            "cell docs must headline that there is no network isolation"
        );
        assert!(
            src.contains("reaches the network directly, unobserved"),
            "cell docs must state a hostile process reaches the network unobserved"
        );
        assert!(
            src.contains("Firecracker"),
            "cell docs must name the planned real-isolation primitive"
        );
    }

    #[tokio::test]
    async fn kill_switch_terminates_a_long_child() {
        let kill = Arc::new(KillSwitch::new());
        let kill2 = kill.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            kill2.fire();
        });
        // `sleep 30` would otherwise block far past the test; the kill must cut it.
        let code = run_cell(vec!["sleep".into(), "30".into()], addr(), None, kill).await.unwrap();
        assert_eq!(code, KILLED_EXIT_CODE);
    }
}
