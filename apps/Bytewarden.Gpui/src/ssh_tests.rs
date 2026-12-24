use super::*;
use bitwarden_ssh::generator::{KeyAlgorithm, generate_sshkey};
use std::{
    process::{Child, Command, ExitStatus, Stdio},
    time::Duration,
};

fn key() -> (Identity, Zeroizing<String>) {
    let k = generate_sshkey(KeyAlgorithm::Ed25519).unwrap();
    (
        Identity {
            public: PublicKey::from_openssh(&k.public_key)
                .unwrap()
                .to_bytes()
                .unwrap(),
            app: Application::Git,
            host: "test.invalid".into(),
            pin: String::new(),
        },
        Zeroizing::new(k.private_key),
    )
}
fn request(id: &Identity, message: &[u8]) -> Vec<u8> {
    let mut frame = vec![13];
    put(&mut frame, &id.public);
    put(&mut frame, message);
    frame.extend_from_slice(&[0; 4]);
    frame
}
fn rejected(reply: Reply) -> bool {
    matches!(reply,Reply::Bytes(v) if v==[5])
}
#[test]
fn git_only_accepts_canonical_namespace_and_single_approval() {
    check_git_signature(b"sha256", &[42; 32]);
    check_git_signature(b"sha512", &[42; 64]);
}

fn check_git_signature(hash: &[u8], digest: &[u8]) {
    let (id, pem) = key();
    let mut data = b"SSHSIG".to_vec();
    put(&mut data, b"git");
    put(&mut data, b"");
    put(&mut data, hash);
    put(&mut data, digest);
    let frame = request(&id, &data);
    let mut c = Connection::default();
    let Reply::Approve(a) = c.handle(&id, &frame) else {
        panic!()
    };
    assert!(a.sign(&pem).is_some());
    assert!(a.sign(&key().1).is_none());
    assert!(rejected(c.handle(&id, &frame)));
    for n in 0..frame.len() {
        assert!(rejected(Connection::default().handle(&id, &frame[..n])))
    }
    data[10] = b'X';
    assert!(rejected(
        Connection::default().handle(&id, &request(&id, &data))
    ));
    assert!(rejected(
        Connection::default().handle(&id, &request(&id, b"arbitrary"))
    ));
}
#[test]
#[ignore = "generates two large RSA test keys"]
fn rsa_generation_import_and_sha2_signing() {
    for (algorithm, bits) in [(KeyAlgorithm::Rsa3072, 3072), (KeyAlgorithm::Rsa4096, 4096)] {
        let generated = generate_sshkey(algorithm).unwrap();
        let decoded = bitwarden_ssh::import::import_key(generated.private_key, None).unwrap();
        assert!(bytewarden_core::desktop::developer_limits::ssh_fits(
            &decoded.private_key,
            &decoded.public_key,
            &decoded.fingerprint,
        ));
        let public = PublicKey::from_openssh(&decoded.public_key).unwrap();
        assert_eq!(public.key_data().rsa().unwrap().key_size(), bits);
        let id = Identity {
            public: public.to_bytes().unwrap(),
            app: Application::Git,
            host: String::new(),
            pin: String::new(),
        };
        let mut data = b"SSHSIG".to_vec();
        for field in [b"git".as_slice(), b"", b"sha512", &[42; 64]] {
            put(&mut data, field);
        }
        let mut frame = request(&id, &data);
        assert!(rejected(Connection::default().handle(&id, &frame)));
        for flags in [2u8, 4] {
            *frame.last_mut().unwrap() = flags;
            let Reply::Approve(a) = Connection::default().handle(&id, &frame) else {
                panic!()
            };
            assert!(a.sign(&decoded.private_key).is_some());
        }
    }
}

#[test]
fn verify_host_and_bind_signed_session() {
    for len in [32, 48, 64] {
        for hostbound in [false, true] {
            check_ssh_session(&[21; 64][..len], hostbound);
        }
    }
}

fn check_ssh_session(sid: &[u8], hostbound: bool) {
    let (mut id, pem) = key();
    id.app = Application::Ssh;
    let (host, host_pem) = key();
    let host_key = PrivateKey::from_openssh(host_pem.as_bytes()).unwrap();
    id.pin = host_key.fingerprint(HashAlg::Sha256).to_string();
    let sig: Signature = host_key.try_sign(sid).unwrap();
    let mut bind = vec![27];
    put(&mut bind, b"session-bind@openssh.com");
    put(&mut bind, &host.public);
    put(&mut bind, sid);
    put(&mut bind, &Vec::<u8>::try_from(sig).unwrap());
    bind.push(0);
    let mut data = vec![];
    put(&mut data, sid);
    data.push(50);
    put(&mut data, b"git");
    put(&mut data, b"ssh-connection");
    let method: &[u8] = if hostbound {
        b"publickey-hostbound-v00@openssh.com"
    } else {
        b"publickey"
    };
    put(&mut data, method);
    data.push(1);
    put(&mut data, b"ssh-ed25519");
    put(&mut data, &id.public);
    if hostbound {
        put(&mut data, &host.public);
    }
    assert!(rejected(
        Connection::default().handle(&id, &request(&id, &data))
    ));
    let mut c = Connection::default();
    assert!(matches!(c.handle(&id,&bind),Reply::Bytes(b) if b==[6]));
    let Reply::Approve(a) = c.handle(&id, &request(&id, &data)) else {
        panic!()
    };
    assert!(a.sign(&pem).is_some());
    let mut other = Connection::default();
    other.handle(&id, &bind);
    data[4] ^= 1;
    assert!(rejected(other.handle(&id, &request(&id, &data))));
    assert!(!trusted("github.com", &id.pin, &id.pin));
    assert!(!trusted("gitlab.com", &id.pin, &id.pin));
    *bind.last_mut().unwrap() = 1;
    assert!(rejected(Connection::default().handle(&id, &bind)));
    *bind.last_mut().unwrap() = 0;
    let n = bind.len();
    bind[n - 2] ^= 1;
    assert!(rejected(Connection::default().handle(&id, &bind)));
}

fn test_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    // Test processes use standard streams and do not need console startup.
    let mut command = Command::new(program);
    command.creation_flags(CREATE_NO_WINDOW);
    command
}

fn setup_shell(setup: &str, commands: &str) -> Command {
    let mut shell = test_command("powershell.exe");
    // Keep Windows system paths, but no inherited Git settings or SSH agent.
    // System ssh-keygen exits before contacting the pipe without ProgramData.
    shell.env_clear();
    for name in [
        "SystemRoot",
        "WINDIR",
        "ProgramData",
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "TEMP",
        "TMP",
    ] {
        if let Some(value) = std::env::var_os(name) {
            shell.env(name, value);
        }
    }
    shell
        .stdin(Stdio::null())
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "$ErrorActionPreference = 'Stop'\n{setup}\n{commands}"
        ));
    shell
}

fn wait_for_child(child: &mut Child, seconds: u64, mut poll: impl FnMut(&Child)) -> ExitStatus {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if start.elapsed() > Duration::from_secs(seconds) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child {} timed out after {seconds}s", child.id());
        }
        poll(child);
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "requires Windows OpenSSH and Git; uses an isolated repository"]
fn windows_git_commit_via_pipe() {
    use crate::browser_bridge::ssh_pipe::{Server, openssh_path};
    use futures::channel::mpsc;
    let (id, pem) = key();
    let public = PublicKey::from_bytes(&id.public).unwrap().to_string();
    let (tx, mut rx) = mpsc::unbounded();
    let server = Server::start(id, tx).unwrap();
    let setup = crate::ssh_agent::terminal_setup(Application::Git, &server.name, &public).unwrap();
    assert!(!setup.contains("PRIVATE KEY"));
    assert!(
        crate::ssh_agent::terminal_setup(
            Application::Git,
            &server.name,
            &format!("{public} comment")
        )
        .is_none()
    );
    let root = std::env::temp_dir().join(format!("bw-ssh-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&root).unwrap();
    struct Clean(std::path::PathBuf);
    impl Drop for Clean {
        fn drop(&mut self) {
            if self.0.parent() == Some(std::env::temp_dir().as_path())
                && self
                    .0
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("bw-ssh-test-")
            {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }
    let _clean = Clean(root.clone());
    std::fs::write(
        root.join("allowed"),
        format!("test@example.invalid {public}\n"),
    )
    .unwrap();
    let commands = format!(
        r#"
git init -q --template=
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
if ($env:SSH_AUTH_SOCK -cne '{pipe}' -or $env:GIT_CONFIG_COUNT -ne '4' -or
    (git config test.previous) -cne 'retained' -or
    (git config gpg.format) -cne 'ssh' -or
    (git config gpg.ssh.program) -cne '{program}' -or
    (git config user.signingkey) -cne 'key::{public}') {{ throw 'Unexpected terminal setup' }}
git -c user.name=Test -c user.email=test@example.invalid commit --allow-empty -S -m synthetic
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
git -c gpg.ssh.allowedSignersFile=allowed verify-commit HEAD
exit $LASTEXITCODE
"#,
        pipe = server.name,
        program = openssh_path(Application::Git).unwrap(),
    );
    let mut child = setup_shell(&setup, &commands)
        .current_dir(&root)
        .env("HOME", &root)
        .env("USERPROFILE", &root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "NUL")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "test.previous")
        .env("GIT_CONFIG_VALUE_0", "retained")
        .spawn()
        .unwrap();
    let mut count = 0;
    let status = wait_for_child(&mut child, 12, |_| {
        if let Ok(p) = rx.try_recv() {
            count += 1;
            p.reply.send(p.request.sign(&pem).unwrap()).unwrap();
        }
    });
    assert!(
        status.success(),
        "Git signing or verification failed: {status}, requests: {count}"
    );
    assert_eq!(count, 1);
}

#[test]
#[ignore = "loopback only, requires Windows OpenSSH and BYTEWARDEN_TEST_PYTHON with Paramiko"]
fn windows_ssh_loopback() {
    use crate::browser_bridge::ssh_pipe::{Server, openssh_path};
    use futures::channel::mpsc;
    use std::io::{BufRead, BufReader};
    struct Cleanup(Child, std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            let _ = std::fs::remove_file(&self.1);
        }
    }
    const FIXTURE: &str = r#"
import paramiko, socket, sys, time
class Fixture(paramiko.ServerInterface):
    def get_allowed_auths(self, username): return 'publickey'
    def check_auth_publickey(self, username, key):
        if username == 'synthetic' and key.get_base64() == sys.argv[1]: return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED
host = paramiko.RSAKey.generate(2048)
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    listener.settimeout(12)
    listener.listen(1)
    print(listener.getsockname()[1], host.fingerprint, host.get_base64(), flush=True)
    conn, _ = listener.accept()
    t = paramiko.Transport(conn)
    t.add_server_key(host)
    t.start_server(server=Fixture())
    deadline = time.monotonic()+12
    while t.is_active() and not t.is_authenticated() and time.monotonic()<deadline: time.sleep(.01)
    print('AUTH' if t.is_authenticated() else 'DENY', flush=True)
    t.close()
"#;
    for (approved, pinned) in [(true, true), (false, true), (true, false)] {
        let (mut id, pem) = key();
        id.app = Application::Ssh;
        id.host = "127.0.0.1".into();
        let public = PublicKey::from_bytes(&id.public).unwrap().to_string();
        let fixture = test_command(std::env::var_os("BYTEWARDEN_TEST_PYTHON").unwrap())
            .args([
                "-I",
                "-c",
                FIXTURE,
                public.split_whitespace().nth(1).unwrap(),
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let file = std::env::temp_dir().join(format!("bw-ssh-{}.hosts", uuid::Uuid::new_v4()));
        let mut cleanup = Cleanup(fixture, file.clone());
        let mut lines = BufReader::new(cleanup.0.stdout.take().unwrap()).lines();
        let header = lines.next().unwrap().unwrap();
        let parts: Vec<_> = header.split_whitespace().collect();
        let port = parts[0].parse::<u16>().unwrap();
        id.pin = if pinned {
            parts[1].into()
        } else {
            "SHA256:untrusted".into()
        };
        std::fs::write(&file, format!("[127.0.0.1]:{port} ssh-rsa {}\n", parts[2])).unwrap();
        let (tx, mut rx) = mpsc::unbounded();
        let server = Server::start(id, tx).unwrap();
        let setup =
            crate::ssh_agent::terminal_setup(Application::Ssh, &server.name, &public).unwrap();
        let mut shell = setup_shell(&setup, "$env:SSH_AUTH_SOCK\n$env:GIT_SSH_COMMAND")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        assert!(wait_for_child(&mut shell, 10, |_| {}).success());
        let stdout = String::from_utf8(shell.wait_with_output().unwrap().stdout).unwrap();
        let mut values = stdout.lines();
        let socket = values.next().unwrap();
        let command = values.next().unwrap();
        let program = openssh_path(Application::Ssh).unwrap();
        assert_eq!(socket, server.name);
        assert_eq!(command, format!("\"{program}\""));
        assert!(values.next().is_none());
        // Launch ssh directly so the pipe client PID is the child PID.
        let mut child = test_command(command.trim_matches('"'))
            .env("SSH_AUTH_SOCK", socket)
            .args([
                "-F",
                "none",
                "-N",
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentityFile=none",
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "GlobalKnownHostsFile=none",
                "-o",
                "UpdateHostKeys=no",
                "-o",
                "ConnectTimeout=6",
                "-o",
                &format!(
                    "UserKnownHostsFile=\"{}\"",
                    file.display().to_string().replace('\\', "/")
                ),
                "-p",
                &port.to_string(),
                "synthetic@127.0.0.1",
            ])
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let mut count = 0;
        let _ = wait_for_child(&mut child, 16, |child| {
            if let Ok(p) = rx.try_recv() {
                count += 1;
                assert_eq!(p.pid, child.id());
                assert!(p.request.description.contains("synthetic@127.0.0.1"));
                if approved && pinned {
                    p.reply.send(p.request.sign(&pem).unwrap()).unwrap();
                }
            }
        });
        assert_eq!(count, usize::from(pinned));
        assert_eq!(
            lines.next().unwrap().unwrap(),
            if approved && pinned { "AUTH" } else { "DENY" }
        );
        drop(server);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            if matches!(rx.try_recv(), Err(mpsc::TryRecvError::Closed)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Closed)));
    }
}
