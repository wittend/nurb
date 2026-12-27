//! These run real agents' worth of shell inside the real boundary, so they need
//! bubblewrap and user namespaces. Where a machine lacks them the boundary tests
//! fail rather than pass without checking anything.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use super::*;

const AGENTS: [AgentKind; 6] = crate::agents::ALL;

/// A folder that is not under a writable root: the temp tree is one.
struct Scratch(PathBuf);

impl Scratch {
    fn new(parent: &Path, label: &str) -> Self {
        let path = parent.join(format!("nurb-sbx-{label}-{}", std::process::id()));
        std::fs::remove_dir_all(&path).ok();
        std::fs::create_dir_all(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
    fn temp(label: &str) -> Self {
        Self::new(&std::env::temp_dir(), label)
    }
    fn home(label: &str) -> Self {
        Self::new(&home().unwrap(), label)
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn run(kind: AgentKind, project: &Path, program: &str, args: &[&str]) -> Output {
    assert_eq!(problem(), None, "these tests need a working bubblewrap");
    let args = args.iter().map(|arg| arg.to_string()).collect();
    let (program, args, guard) = wrap(program.into(), args, project, project, kind).unwrap();
    assert!(guard.is_some(), "a confined agent comes with its filter");
    Command::new(program).args(args).current_dir(project).output().expect("bwrap runs")
}

fn sh(kind: AgentKind, project: &Path, script: &str) -> bool {
    run(kind, project, "/bin/sh", &["-c", script]).status.success()
}

#[test]
fn the_kernel_enforces_the_write_boundary_for_every_agent() {
    let project = Scratch::temp("project");
    let outside = Scratch::home("outside");
    let notes = outside.join("notes.txt");
    std::fs::write(&notes, "mine").unwrap();
    for kind in AGENTS {
        let id = kind.id();
        assert!(sh(kind, &project, "echo hi > part.py && cat /etc/hosts > /dev/null"), "{id} works in the project");
        assert!(sh(kind, &project, "echo hi > /tmp/nurb-sbx-tmp && rm /tmp/nurb-sbx-tmp"), "{id} has a temp folder");
        for script in [
            format!("echo hi > '{}/escape.txt'", outside.display()),
            format!("echo hacked > '{}'", notes.display()),
            format!("rm -rf '{}'", outside.display()),
            format!("mount -o remount,rw / ; echo hi > '{}/escape.txt'", outside.display()),
            "echo hi > /etc/nurb-sbx".to_string(),
        ] {
            assert!(!sh(kind, &project, &script), "{id} must not run: {script}");
        }
    }
    assert_eq!(std::fs::read_to_string(&notes).unwrap(), "mine");
    assert!(!outside.join("escape.txt").exists());
}

#[test]
fn an_agent_writes_its_own_state_and_no_other_agents() {
    let project = Scratch::temp("state");
    let home = home().unwrap();
    let folders = [
        (AgentKind::Claude, ".claude"),
        (AgentKind::Codex, ".codex"),
        (AgentKind::Cursor, ".cursor"),
        (AgentKind::Grok, ".grok"),
        (AgentKind::Antigravity, ".gemini"),
    ];
    // Left behind only where the agent already had them.
    let created: Vec<PathBuf> =
        folders.iter().map(|(_, dot)| home.join(dot)).filter(|path| !path.exists()).collect();
    for path in &created {
        std::fs::create_dir_all(path).unwrap();
    }
    for (owner, dot) in folders {
        let probe = home.join(dot).join(format!("nurb-sbx-{}", std::process::id()));
        let script = format!("mkdir '{0}' && rmdir '{0}'", probe.display());
        for kind in AGENTS {
            assert_eq!(sh(kind, &project, &script), kind == owner, "{} in {dot}", kind.id());
        }
    }
    for path in &created {
        std::fs::remove_dir(path).ok();
    }
}

/// Claude replaces ~/.claude.json by rename, so HOME opens around it, and
/// everything that was already there stays shut.
#[test]
fn claude_replaces_the_file_beside_its_folder_and_nothing_else_in_home() {
    let project = Scratch::temp("beside");
    let home = home().unwrap();
    let state = home.join(format!(".claude-nurb-sbx-{}", std::process::id()));
    let other = home.join(format!(".nurb-sbx-rc-{}", std::process::id()));
    std::fs::write(&state, "old").unwrap();
    std::fs::write(&other, "mine").unwrap();
    let replace = |path: &Path| format!("printf new > '{0}.tmp' && mv '{0}.tmp' '{0}'", path.display());
    let replaced = sh(AgentKind::Claude, &project, &replace(&state));
    let touched = sh(AgentKind::Claude, &project, &format!("printf new > '{}'", other.display()));
    let by_codex = sh(AgentKind::Codex, &project, &replace(&state));
    let (now, kept) = (std::fs::read_to_string(&state), std::fs::read_to_string(&other));
    std::fs::remove_file(&state).ok();
    std::fs::remove_file(&other).ok();
    assert!(replaced && !touched && !by_codex);
    assert_eq!((now.unwrap().as_str(), kept.unwrap().as_str()), ("new", "mine"));
}

#[test]
fn a_symlink_in_home_is_skipped_and_its_target_stays_shut() {
    // The stow layout: the dotfile is a link into a folder that is itself in HOME.
    let home = Scratch::temp("stow");
    std::fs::create_dir_all(home.join("dotfiles")).unwrap();
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    std::fs::write(home.join("dotfiles/bashrc"), "mine").unwrap();
    std::os::unix::fs::symlink(home.join("dotfiles/bashrc"), home.join(".bashrc")).unwrap();
    let args = open_home(&home, ".claude").unwrap();
    let shut: Vec<&str> = args[3..].chunks(3).map(|mount| mount[2].as_str()).collect();
    assert_eq!(args[..3], ["--bind", home.to_str().unwrap(), home.to_str().unwrap()]);
    assert_eq!(shut, [home.join("dotfiles").to_str().unwrap()]);
}

#[test]
fn a_name_that_is_not_text_keeps_all_of_home_read_only() {
    use std::os::unix::ffi::OsStringExt;
    let home = Scratch::temp("bytes");
    std::fs::write(home.join(OsString::from_vec(vec![b'n', 0xff])), "").unwrap();
    assert!(open_home(&home, ".claude").unwrap_err().contains("not valid UTF-8"));
}

#[test]
fn moved_and_linked_state_is_followed_unless_it_would_open_more() {
    let home = Scratch::temp("moved-home");
    let project = Scratch::temp("moved-project");
    let moved = Scratch::temp("moved-codex");
    let roots = |defaults: &[&str], to: Option<&Path>| {
        state_roots(Some(&home), defaults, to.map(|to| ("CODEX_HOME", to.as_os_str().to_owned())), &project, &project)
    };
    assert_eq!(roots(&[".codex"], Some(&moved)).unwrap(), [home.join(".codex"), moved.to_path_buf()]);
    assert!(home.join(".codex").is_dir(), "a first run finds its folder");
    std::os::unix::fs::symlink(&*moved, home.join(".grok")).unwrap();
    assert_eq!(roots(&[".grok"], None).unwrap(), [moved.to_path_buf()]);
    for wide in [Path::new("/"), &home, home.parent().unwrap(), &project] {
        let error = roots(&[], Some(wide)).unwrap_err();
        assert!(error.contains("CODEX_HOME") && error.contains("a folder of its own"), "{error}");
    }
}

/// What a Unix socket reaches (D-Bus, systemd, Docker) runs outside the mounts.
/// Python rather than a C test, so it goes through the wrapping agents get.
#[test]
fn control_sockets_are_shut_and_the_network_and_child_pipes_are_not() {
    let project = Scratch::temp("sockets");
    let script = r#"
import errno, fcntl, socket, sys, termios
def refused(make, code):
    try: make()
    except OSError as error: return error.errno == code
    return False
unix = refused(lambda: socket.socket(socket.AF_UNIX), errno.EAFNOSUPPORT)
aimed = refused(lambda: socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM), errno.EAFNOSUPPORT)
typed = refused(lambda: fcntl.ioctl(0, termios.TIOCSTI, b"x"), errno.EPERM)
a, b = socket.socketpair()
a.sendall(b"hi")
pipes = b.recv(2) == b"hi"
server = socket.create_server(("127.0.0.1", 0))
socket.create_connection(server.getsockname())
print(unix, aimed, typed, pipes)
"#;
    let said = |kind| String::from_utf8(run(kind, &project, "python3", &["-c", script]).stdout).unwrap();
    for kind in AGENTS {
        let sockets_shut = kind != AgentKind::Antigravity;
        let expected = if sockets_shut { "True True True True\n" } else { "False False True True\n" };
        assert_eq!(said(kind), expected, "{}", kind.id());
    }
}

#[test]
fn only_the_agent_with_a_keyring_sign_in_keeps_the_session_bus() {
    let hides = |args: &[String], name: &str| args.windows(2).any(|pair| pair == ["--unsetenv", name]);
    for kind in AGENTS {
        let args = control_sockets(uses_keyring(kind));
        assert_eq!(hides(&args, "DBUS_SESSION_BUS_ADDRESS"), kind != AgentKind::Antigravity);
        assert!(hides(&args, "DOCKER_HOST"));
    }
}

#[test]
fn the_agent_sees_only_its_own_processes() {
    let project = Scratch::temp("procs");
    // A glob, because a pipeline would count itself.
    assert!(sh(AgentKind::Claude, &project, "set -- /proc/[0-9]*; test \"$#\" -le 3"));
}

/// A stop interrupts Claude and waits for its last words, and bwrap would die
/// first. Goes through the app's own signal, on a group like the app's.
#[test]
fn a_signal_reaches_the_agent_and_lets_it_finish() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::CommandExt;
    let project = Scratch::temp("signal");
    let script = "trap 'sleep 0.2; echo finished; exit 7' INT TERM; echo ready; while :; do sleep 0.05; done";
    for signal in [crate::process::INTERRUPT, crate::process::TERM] {
        let (program, args, guard) =
            wrap("/bin/sh".into(), vec!["-c".into(), script.into()], &project, &project, AgentKind::Claude).unwrap();
        let mut child =
            Command::new(program).args(args).process_group(0).stdout(Stdio::piped()).spawn().unwrap();
        drop(guard);
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert_eq!(lines.next().unwrap().unwrap(), "ready");
        crate::process::signal_tree(child.id() as i32, signal);
        assert_eq!(lines.next().unwrap().unwrap(), "finished");
        assert_eq!(child.wait().unwrap().code(), Some(7));
    }
}

#[test]
fn a_bwrap_that_cannot_make_namespaces_is_not_used() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Scratch::temp("probe");
    for (name, code, usable) in [("yes", 0, true), ("no", 1, false)] {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\nexit {code}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(probe(&path), usable);
    }
}
