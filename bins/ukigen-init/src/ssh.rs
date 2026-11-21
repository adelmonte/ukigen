//! Remote LUKS unlock over SSH (booster's ssh.go): public-key auth only, a prompt that
//! offers the typed passphrase to every device still waiting for one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use zeroize::Zeroizing;

use crate::log::{debug, info, warning};

static ENABLED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN: Mutex<Option<tokio::sync::watch::Sender<bool>>> = Mutex::new(None);
const MAX_ATTEMPTS: u32 = 10;

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Parse an authorized_keys file (options before the key type are allowed).
pub fn parse_authorized_keys(text: &str) -> Vec<PublicKey> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let key = fields.iter().enumerate().find_map(|(i, f)| {
            let b64 = fields.get(i + 1)?;
            PublicKey::from_openssh(&format!("{f} {b64}")).ok()
        });
        match key {
            Some(k) => out.push(k),
            None => warning!("ssh: ignoring unparsable authorized_keys line"),
        }
    }
    out
}

#[derive(Default)]
struct Line {
    buf: Zeroizing<Vec<u8>>,
    attempts: u32,
}

#[derive(Clone)]
struct Handler {
    keys: Arc<Vec<PublicKey>>,
    peer: String,
    lines: Arc<Mutex<HashMap<ChannelId, Line>>>,
}

fn send(session: &mut Session, ch: ChannelId, s: &str) {
    let _ = session.data(ch, s.as_bytes().to_vec());
}

fn prompt(session: &mut Session, ch: ChannelId) -> bool {
    let names = crate::tokens::pending_names();
    if names.is_empty() {
        send(session, ch, "All devices unlocked.\r\n");
        return false;
    }
    send(session, ch, &format!("Enter passphrase for {}: ", names.join(", ")));
    true
}

fn finish(session: &mut Session, ch: ChannelId) {
    let _ = session.exit_status_request(ch, 0);
    let _ = session.eof(ch);
    let _ = session.close(ch);
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    // russh has already verified the client's signature for this key
    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        if self.keys.iter().any(|k| k.key_data() == key.public_key.key_data()) {
            info!("ssh: {} authenticated as {user:?}", self.peer);
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, _session: &mut Session) -> Result<(), Self::Error> {
        self.lines.lock().unwrap().insert(channel.id(), Line::default());
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _w: u32,
        _h: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        if !prompt(session, channel) {
            finish(session, channel);
        }
        Ok(())
    }

    async fn exec_request(&mut self, channel: ChannelId, _data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        self.shell_request(channel, session).await
    }

    async fn data(&mut self, channel: ChannelId, data: &[u8], session: &mut Session) -> Result<(), Self::Error> {
        // split into complete lines (one packet may carry several), keep the partial rest
        let mut lines_in: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        {
            let mut lines = self.lines.lock().unwrap();
            let Some(l) = lines.get_mut(&channel) else { return Ok(()) };
            for &b in data {
                match b {
                    0x03 => {
                        drop(lines);
                        send(session, channel, "\r\n");
                        finish(session, channel);
                        return Ok(());
                    }
                    0x04 if l.buf.is_empty() && lines_in.is_empty() => {
                        drop(lines);
                        finish(session, channel);
                        return Ok(());
                    }
                    b'\r' | b'\n' | 0x04 => {
                        // CRLF from some clients: an empty line right after a CR is skipped below
                        lines_in.push(std::mem::take(&mut l.buf));
                    }
                    0x7f | 0x08 => {
                        l.buf.pop();
                    }
                    0x15 => l.buf.clear(), // Ctrl-U
                    b if b >= 0x20 && l.buf.len() < 512 => l.buf.push(b),
                    _ => {}
                }
            }
        }
        for pass in lines_in {
            send(session, channel, "\r\n");
            if pass.is_empty() {
                continue;
            }
            let attempts = {
                let mut lines = self.lines.lock().unwrap();
                let l = lines.entry(channel).or_default();
                l.attempts += 1;
                l.attempts
            };
            crate::console::status("Unlocking via SSH...");
            let unlocked = tokio::task::spawn_blocking(move || crate::tokens::submit_passphrase(&pass)).await.unwrap_or_default();
            if unlocked.is_empty() {
                crate::console::status("");
                send(session, channel, "Passphrase did not unlock any device. Try again or disconnect.\r\n");
            }
            for name in &unlocked {
                info!("ssh: {} unlocked {name}", self.peer);
                send(session, channel, &format!("Unlocked: {name}\r\n"));
            }
            if attempts >= MAX_ATTEMPTS {
                send(session, channel, "Too many attempts, disconnecting.\r\n");
                finish(session, channel);
                return Ok(());
            }
            if crate::tokens::pending_names().is_empty() {
                break;
            }
        }
        if !prompt(session, channel) {
            finish(session, channel);
        }
        Ok(())
    }
}

/// Start the SSH server (in its own thread) when the image carries SSH unlock settings.
pub fn start(cfg: &crate::config::Network) {
    if cfg.ssh_authorized_keys.is_empty() {
        return;
    }
    let host = match PrivateKey::from_openssh(cfg.ssh_host_key.trim()).or_else(|_| russh::keys::decode_secret_key(&cfg.ssh_host_key, None)) {
        Ok(k) => k,
        Err(e) => {
            warning!("ssh: invalid host key: {e}");
            return;
        }
    };
    let keys = parse_authorized_keys(&cfg.ssh_authorized_keys);
    if keys.is_empty() {
        warning!("ssh: no valid authorized keys, not starting server");
        return;
    }
    let listen = if cfg.ssh_listen.is_empty() { ":22".to_string() } else { cfg.ssh_listen.clone() };
    let addr = if listen.starts_with(':') { format!("0.0.0.0{listen}") } else { listen };
    ENABLED.store(true, Ordering::Relaxed);
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    *SHUTDOWN.lock().unwrap() = Some(stop_tx);
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                warning!("ssh: runtime: {e}");
                return;
            }
        };
        rt.block_on(async move {
            let config = Arc::new(russh::server::Config {
                server_id: russh::SshId::Standard("SSH-2.0-ukigen".into()),
                keys: vec![host],
                max_auth_attempts: 6,
                methods: russh::MethodSet::from(&[russh::MethodKind::PublicKey][..]),
                auth_rejection_time: std::time::Duration::from_millis(500),
                inactivity_timeout: Some(std::time::Duration::from_secs(600)),
                ..Default::default()
            });
            // the network comes up asynchronously: retry binding until it does
            let listener = loop {
                match tokio::net::TcpListener::bind(&addr).await {
                    Ok(l) => break l,
                    Err(e) => {
                        debug!("ssh: listen {addr}: {e}");
                        if *stop_rx.borrow() {
                            return;
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
            };
            info!("ssh: listening on {addr}");
            let keys = Arc::new(keys);
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => return,
                    acc = listener.accept() => {
                        let Ok((sock, peer)) = acc else { continue };
                        let h = Handler { keys: keys.clone(), peer: peer.to_string(), lines: Arc::default() };
                        let config = config.clone();
                        let mut stop = stop_rx.clone();
                        tokio::spawn(async move {
                            match russh::server::run_stream(config, sock, h).await {
                                Ok(session) => {
                                    tokio::select! {
                                        r = session => if let Err(e) = r { debug!("ssh: session ended: {e}"); },
                                        _ = stop.changed() => {}
                                    }
                                }
                                Err(e) => debug!("ssh: handshake from {peer} failed: {e}"),
                            }
                        });
                    }
                }
            }
        });
    });
}

/// Stop listening and drop all sessions (before switch_root).
pub fn shutdown() {
    if let Some(tx) = SHUTDOWN.lock().unwrap().take() {
        let _ = tx.send(true);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn authorized_keys_with_options() {
        let k = super::parse_authorized_keys(
            "# c\nfrom=\"10.0.0.1\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGXk3j3sK1nM5n5wQ8a5Gkq3l3tq2m6l0u4WzQ1x2Y3z me\njunk line\n",
        );
        assert_eq!(k.len(), 1);
    }
}
