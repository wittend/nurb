//! The Linux renderer of the agent boundary: bubblewrap mounts the whole
//! filesystem read-only and binds the writable roots back, and a seccomp filter
//! closes the ways around a mount namespace (Unix sockets, which reach D-Bus,
//! systemd and Docker, and typing into the terminal nurb was started from).
//! IP networking stays, because the agents and nurb's own tools need it.

use std::ffi::OsString;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;

use super::home;
use crate::agents::AgentKind;

/// The seccomp filter's read end. bwrap reads it through an inherited fd, so
/// the caller holds this until the child has been spawned.
pub(crate) type Guard = Option<OwnedFd>;

/// Why agents run unconfined on this machine. The app shows it, with the fix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Problem {
    /// No bubblewrap in the system's own folders.
    Missing,
    /// bubblewrap is there and the system refuses it the namespaces, as Ubuntu
    /// 24.04 does until an AppArmor profile allows it.
    Blocked,
}

impl Problem {
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Blocked => "blocked",
        }
    }
}

/// Asked once: a fix to the host takes effect when nurb is reopened, and every
/// spawn and the notice on screen agree until then.
pub(crate) fn problem() -> Option<Problem> {
    bwrap().err()
}

fn bwrap() -> Result<&'static Path, Problem> {
    static BWRAP: OnceLock<Result<PathBuf, Problem>> = OnceLock::new();
    BWRAP
        .get_or_init(|| {
            // Fixed paths, never PATH: whatever is found here is the guard.
            let found = ["/usr/bin/bwrap", "/bin/bwrap"].map(PathBuf::from).into_iter().find(|path| path.is_file());
            let result = match found {
                None => Err(Problem::Missing),
                Some(path) if probe(&path) => Ok(path),
                Some(_) => Err(Problem::Blocked),
            };
            if let Err(problem) = &result {
                eprintln!("[acp:sandbox] bubblewrap is {}, so agents run unsandboxed", problem.id());
            }
            result
        })
        .as_deref()
        .map_err(|problem| *problem)
}

/// Whether this bwrap can really build the namespaces and load the filter here.
fn probe(bwrap: &Path) -> bool {
    let Ok(filter) = filter_fd(false) else {
        return false;
    };
    crate::process::command(bwrap)
        .args(["--seccomp", &filter.as_raw_fd().to_string()])
        .args(NAMESPACES)
        .arg("/bin/true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// The PID namespace keeps `/proc/<pid>/root` of an outside process from being
/// a way around the mounts, and takes every descendant with it when it ends.
/// Capabilities go too, or an app run as root could remount what is read-only.
const NAMESPACES: [&str; 12] = [
    "--ro-bind", "/", "/", "--dev", "/dev", "--unshare-ipc", "--unshare-pid", "--proc", "/proc",
    "--cap-drop", "ALL", "--die-with-parent",
];

pub(super) fn wrap(
    program: String,
    args: Vec<String>,
    project: &Path,
    engine_root: &Path,
    kind: AgentKind,
) -> Result<(String, Vec<String>, Guard), String> {
    let Ok(bwrap) = bwrap() else {
        let (program, args) = crate::process::managed_args(program, args);
        return Ok((program, args, None));
    };
    let keyring = uses_keyring(kind);
    let filter = filter_fd(keyring).map_err(|error| format!("could not prepare the agent's sandbox: {error}"))?;
    let mut wrapped = vec!["--seccomp".to_string(), filter.as_raw_fd().to_string()];
    wrapped.extend(mounts(project, engine_root, kind)?);
    wrapped.extend(control_sockets(keyring));
    wrapped.push(program);
    wrapped.extend(args);
    // Outermost, so bwrap itself is also spared an AppImage's older libraries.
    let (program, args) = crate::process::managed_args(bwrap.to_string_lossy().into_owned(), wrapped);
    Ok((program, args, Some(filter)))
}

/// Antigravity keeps its sign-in in the desktop keyring, which is only reachable
/// over the D-Bus session bus. Without it every chat would come up signed out,
/// so that one agent keeps the bus. The file boundary is the same, but the bus
/// can start programs outside it, so for this agent it stops accidents rather
/// than a determined program. The others keep their sign-ins in files.
fn uses_keyring(kind: AgentKind) -> bool {
    kind == AgentKind::Antigravity
}

/// Everything read-only, then the writable roots on top. Later mounts win.
fn mounts(project: &Path, engine_root: &Path, kind: AgentKind) -> Result<Vec<String>, String> {
    let mut args: Vec<String> = NAMESPACES.map(String::from).to_vec();
    // Claude alone keeps a file beside its folder (~/.claude.json) and replaces
    // it by rename, which needs a writable HOME around it.
    if kind == AgentKind::Claude {
        if let Some(home) = home().and_then(|home| home.canonicalize().ok()) {
            match open_home(&home, ".claude") {
                Ok(mounts) => args.extend(mounts),
                Err(why) => eprintln!("[acp:sandbox] {why}; keeping all of HOME read-only"),
            }
        }
    }
    let mut roots = super::writable_roots(project, engine_root);
    for root in agent_state(kind, project, engine_root)? {
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    for root in roots {
        match root.to_str() {
            // `try`, because a root can vanish before the exec: that narrows the
            // boundary, and must not stop the agent from starting.
            Some(root) => args.extend(["--bind-try".into(), root.into(), root.into()]),
            None => eprintln!("[acp:sandbox] {} is not valid UTF-8, so it stays read-only", root.display()),
        }
    }
    Ok(args)
}

/// HOME writable, with everything already in it except the agent's own state
/// bound back read-only. A symlink cannot be a mount destination (bwrap would
/// mount over its target), so it is skipped: its target stays protected, and
/// only the link itself is replaceable, like a dotfile that does not exist yet.
fn open_home(home: &Path, state: &str) -> Result<Vec<String>, String> {
    let unreadable = |error: std::io::Error| format!("could not list HOME: {error}");
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{} is not valid UTF-8", path.display()))
    };
    let mut args = vec!["--bind".to_string(), text(home)?, text(home)?];
    for entry in std::fs::read_dir(home).map_err(unreadable)? {
        let path = entry.map_err(unreadable)?.path();
        // The error is a dead network mount, which bwrap would refuse to start
        // over and nothing can be written to.
        let Ok(found) = path.symlink_metadata() else {
            continue;
        };
        let name = text(&path)?;
        if found.is_symlink() || path.file_name().is_some_and(|name| name.to_string_lossy().starts_with(state)) {
            continue;
        }
        args.extend(["--ro-bind-try".into(), name.clone(), name]);
    }
    Ok(args)
}

/// Where the spawned agent keeps its sign-in, settings and conversations. Only
/// its own: one agent has no business in another's. Your own model lives inside
/// the engine root, which is writable already.
fn agent_state(kind: AgentKind, project: &Path, engine_root: &Path) -> Result<Vec<PathBuf>, String> {
    let (defaults, moved): (&[&str], Option<&str>) = match kind {
        // Named for when they are symlinks into a dotfiles folder.
        AgentKind::Claude => (&[".claude", ".claude.json"], Some("CLAUDE_CONFIG_DIR")),
        AgentKind::Codex => (&[".codex"], Some("CODEX_HOME")),
        AgentKind::Cursor => (&[".cursor", ".config/cursor"], None),
        AgentKind::Grok => (&[".grok"], None),
        AgentKind::Antigravity => (&[".gemini"], None),
        AgentKind::Own => (&[], None),
    };
    let moved = moved.and_then(|name| Some((name, std::env::var_os(name).filter(|value| !value.is_empty())?)));
    state_roots(home().as_deref(), defaults, moved, project, engine_root)
}

fn state_roots(
    home: Option<&Path>,
    defaults: &[&str],
    moved: Option<(&str, OsString)>,
    project: &Path,
    engine_root: &Path,
) -> Result<Vec<PathBuf>, String> {
    let mut candidates = Vec::new();
    for name in defaults {
        let Some(path) = home.map(|home| home.join(name)) else {
            continue;
        };
        // An agent's first run creates its folder, which a read-only HOME refuses.
        if path.extension().is_none() {
            if let Err(error) = std::fs::create_dir_all(&path) {
                eprintln!("[acp:sandbox] could not create {}: {error}", path.display());
            }
        }
        candidates.push((name.to_string(), path));
    }
    if let Some((name, path)) = moved {
        candidates.push((name.to_string(), PathBuf::from(path)));
    }
    let mut roots = Vec::new();
    for (name, path) in candidates {
        let Ok(real) = path.canonicalize() else {
            continue;
        };
        // A state folder that holds HOME, the project or the engine would open
        // all of it, so it is a mistake to report rather than a root to grant.
        for inside in [home, Some(project), Some(engine_root)].into_iter().flatten() {
            if inside.canonicalize().is_ok_and(|inside| inside.starts_with(&real)) {
                return Err(format!(
                    "{name} points at {}, which holds more than this agent's own files. Give it a folder of its own, then reopen nurb.",
                    real.display()
                ));
            }
        }
        roots.push(real);
    }
    Ok(roots)
}

/// Hides the per-user sockets and what points at them. The filter refuses the
/// sockets anyway; this also covers the agent that is allowed them.
fn control_sockets(keep_bus: bool) -> Vec<String> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", unsafe { libc::geteuid() })));
    let mut args = Vec::new();
    if let Some(runtime) = runtime.canonicalize().ok().filter(|path| path.is_dir()).as_deref().and_then(Path::to_str) {
        args.extend(["--tmpfs".to_string(), runtime.into()]);
        if keep_bus {
            let bus = format!("{runtime}/bus");
            args.extend(["--bind-try".into(), bus.clone(), bus]);
        }
    }
    let mut hidden = vec!["DBUS_SYSTEM_BUS_ADDRESS", "DOCKER_HOST", "CONTAINER_HOST"];
    if !keep_bus {
        hidden.push("DBUS_SESSION_BUS_ADDRESS");
    }
    for name in hidden {
        args.extend(["--unsetenv".into(), name.into()]);
    }
    args
}

/// The filter in a pipe bwrap can inherit. Far below a pipe's capacity, so the
/// write never blocks.
fn filter_fd(unix_sockets: bool) -> std::io::Result<OwnedFd> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (read, mut write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1])) };
    for rule in filter(unix_sockets) {
        write.write_all(&rule.code.to_ne_bytes())?;
        write.write_all(&[rule.jt, rule.jf])?;
        write.write_all(&rule.k.to_ne_bytes())?;
    }
    if unsafe { libc::fcntl(read.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(read)
}

/// The seccomp program. A stream socketpair is allowed on purpose: it is how
/// Node and Bun give a child its pipes, and it only ever talks to its own other
/// end. A datagram pair can be re-aimed at any socket, so it is refused.
fn filter(unix_sockets: bool) -> Vec<libc::sock_filter> {
    const LOAD: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    const EQUAL: u32 = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    const AT_LEAST: u32 = libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K;
    const MASK: u32 = libc::BPF_ALU | libc::BPF_AND | libc::BPF_K;
    const RETURN: u32 = libc::BPF_RET | libc::BPF_K;
    // Offsets into seccomp_data; the low half of each argument, little-endian.
    const NUMBER: u32 = 0;
    const ARCH: u32 = 4;
    const FIRST: u32 = 16;
    const SECOND: u32 = 24;
    // AUDIT_ARCH_*, which libc does not carry. Any other machine matches
    // nothing, the probe fails, and the app says agents run unsandboxed.
    let arch = match std::env::consts::ARCH {
        "x86_64" => 0xc000_003e,
        "aarch64" => 0xc000_00b7,
        _ => 0,
    };
    let refused = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let no_family = libc::SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32;
    let allowed = libc::SECCOMP_RET_ALLOW;
    let op = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter { code: code as u16, jt, jf, k };
    let mut rules = vec![
        op(LOAD, ARCH, 0, 0),
        op(EQUAL, arch, 1, 0),
        op(RETURN, refused, 0, 0),
        op(LOAD, NUMBER, 0, 0),
        // The x32 table, a second set of numbers for the same calls.
        op(AT_LEAST, 0x4000_0000, 0, 1),
        op(RETURN, refused, 0, 0),
        // io_uring opens sockets without the socket call.
        op(EQUAL, libc::SYS_io_uring_setup as u32, 0, 1),
        op(RETURN, refused, 0, 0),
        // Typing into the terminal nurb was started from.
        op(EQUAL, libc::SYS_ioctl as u32, 0, 5),
        op(LOAD, SECOND, 0, 0),
        op(EQUAL, libc::TIOCSTI as u32, 1, 0),
        op(EQUAL, libc::TIOCLINUX as u32, 0, 1),
        op(RETURN, refused, 0, 0),
        op(RETURN, allowed, 0, 0),
    ];
    if !unix_sockets {
        rules.extend([
            op(EQUAL, libc::SYS_socket as u32, 0, 4),
            op(LOAD, FIRST, 0, 0),
            op(EQUAL, libc::AF_UNIX as u32, 0, 1),
            op(RETURN, no_family, 0, 0),
            op(RETURN, allowed, 0, 0),
            op(EQUAL, libc::SYS_socketpair as u32, 0, 5),
            op(LOAD, SECOND, 0, 0),
            op(MASK, 0xf, 0, 0),
            op(EQUAL, libc::SOCK_STREAM as u32, 2, 0),
            op(EQUAL, libc::SOCK_SEQPACKET as u32, 1, 0),
            op(RETURN, no_family, 0, 0),
        ]);
    }
    rules.push(op(RETURN, allowed, 0, 0));
    rules
}

#[cfg(test)]
#[path = "linux_tests.rs"]
mod tests;
