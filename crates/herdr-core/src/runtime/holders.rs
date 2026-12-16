use super::*;
use std::io::BufRead;
use std::path::Path;

impl Core {
    pub(super) fn start_holder(self: &Arc<Self>) -> io::Result<()> {
        let _starting = self.holder_start.lock().unwrap_or_else(|p| p.into_inner());
        if self.lock().stopping || self.restart.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(io::Error::other("the core is stopping or restarting"));
        }
        if self.lock().current().is_some() {
            return Ok(());
        }
        // 8 hex: unique enough among one session's holders, and socket paths are short (macOS: 104 bytes).
        let prefix = Self::holder_prefix(&self.paths.holder_socket);
        let socket = format!("{prefix}{}.sock", &platform::random_hex()[..crate::paths::HOLDER_ID]);
        crate::client::spawn_detached(&self.paths, &["hold", "--socket", &socket], "holder.log")?;
        let stream = crate::client::wait_for_socket(socket.as_ref(), "holder").map_err(io::Error::other)?;
        self.take_over(stream, true, socket.as_ref(), None, None)?
            .ok_or_else(|| io::Error::other("holder socket is a core endpoint"))
            .map(drop)
    }

    /// Generated holders insert their id before `.sock` (older holders use 32 hex digits).
    fn holder_prefix(socket: &Path) -> String {
        let base = socket.display().to_string();
        format!("{}.", base.strip_suffix(".sock").unwrap_or(&base))
    }

    /// At startup: adopt from every holder still running. Live records no holder
    /// runs any more ended with it (a reboot, a killed holder).
    pub(super) fn attach_all(self: &Arc<Self>) -> io::Result<()> {
        let primary = &self.paths.holder_socket;
        let mut sockets: Vec<_> = platform::holder_endpoints(primary, &Self::holder_prefix(primary))?
            .into_iter()
            .map(|path| (path, false))
            .collect();
        let legacy = self.paths.socket.with_extension("holder.sock");
        let (legacy_owners, legacy_pids) = if platform::HOLDER_CAN_ALIAS_CORE && legacy != *primary {
            let (pids, has_holders) = {
                let reg = &self.lock().reg;
                let has_holders = !reg.holder_pids.is_empty()
                    || reg
                        .terminals
                        .values()
                        .any(|t| t.is_live() && t.holder.as_ref().or(reg.holder.as_ref()).is_some());
                (reg.holder_pids.clone(), has_holders)
            };
            let legacy_paths = if has_holders {
                platform::holder_endpoints(&legacy, &Self::holder_prefix(&legacy))?
            } else {
                Vec::new()
            };
            let log = self.paths.state.join("holder.log");
            let owners = if !legacy_paths.is_empty() && log.try_exists()? {
                platform::holder_log_processes(&log)?
            } else {
                Default::default()
            };
            sockets.extend(legacy_paths.into_iter().map(|path| (path, true)));
            (owners, pids)
        } else {
            Default::default()
        };
        let mut unverified_legacy = false;
        let mut adopted = HashSet::new();
        for (socket, legacy) in sockets {
            let connected = match platform::connect(&socket) {
                Err(err)
                    if platform::HOLDER_CAN_ALIAS_CORE
                        && matches!(
                            err.kind(),
                            io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::UnexpectedEof
                        ) =>
                {
                    std::thread::sleep(Duration::from_millis(50));
                    platform::connect(&socket)
                }
                other => other,
            };
            match connected {
                Ok(stream) => {
                    // HELLO drops the previous connection, so verify the session's log owner first.
                    let expected = if legacy {
                        let (pid, start) = platform::holder_peer_identity(&stream)?;
                        let instance = legacy_pids.iter().find(|(_, known)| **known == pid).map(|(id, _)| id.as_str());
                        if legacy_owners.get(&pid) != Some(&start) {
                            unverified_legacy |= instance.is_some() || legacy_pids.is_empty();
                            continue;
                        }
                        instance
                    } else {
                        None
                    };
                    adopted.extend(self.take_over(stream, false, &socket, None, expected)?.unwrap_or_default());
                }
                Err(err)
                    if !platform::HOLDER_CAN_ALIAS_CORE
                        || matches!(
                            err.kind(),
                            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound | io::ErrorKind::InvalidData
                        ) =>
                {
                    platform::remove_endpoint(&socket); // holder is gone or stale port reused
                }
                Err(err) => {
                    eprintln!("core: kept holder endpoint {} after transient error: {err}", socket.display());
                }
            }
        }
        let mut st = self.lock();
        // Kept records already waiting for a shell retain why they stopped.
        // A normal stop must not turn into crash cleanup on the next start.
        // A replacement still claimed by a holder (holder set, no pid yet) is
        // not waiting: if that holder is gone, it was lost like any other.
        let lost: Vec<u32> = st
            .reg
            .terminals
            .values()
            .filter(|t| t.is_live() && !(t.program_lost() && t.holder.is_none()) && !adopted.contains(&t.id()))
            .map(|t| t.id())
            .collect();
        if unverified_legacy && !lost.is_empty() {
            return Err(io::Error::other("cannot verify a running legacy holder against this session's holder.log"));
        }
        holder_log::startup(&st.reg, &lost);
        let State { reg, holders, disconnected, .. } = &mut *st;
        reg.holder_pids
            .retain(|id, _| disconnected.contains_key(id) || holders.iter().any(|link| &link.instance == id));
        for id in lost {
            self.record_finish(&mut st, id, Exit { code: None, signal: None }, "stopped_by_restart");
        }
        // Whatever lost holders left running, even if a crash cut an earlier
        // cleanup short: sweeping again is harmless.
        let leftovers = st
            .reg
            .terminals
            .values()
            .filter(|t| matches!(t.reason.as_deref(), Some("holder_lost" | "stopped_by_restart")));
        self.sweep_in_background(leftovers.filter_map(|t| t.scope.clone()).collect());
        crate::exec::sweep_leftovers(&self.paths.state);
        crate::put::sweep(&self.paths.state);
        self.prune(&mut st);
        self.save(&st);
        Ok(())
    }

    /// Takes over one holder and adopts what it runs; a core endpoint is skipped.
    /// `answered` is dropped once the holder's welcome and tails are in.
    pub(super) fn take_over(
        self: &Arc<Self>,
        mut stream: UnixStream,
        require_current: bool,
        path: &std::path::Path,
        answered: Option<mpsc::Sender<()>>,
        expected_instance: Option<&str>,
    ) -> io::Result<Option<Vec<u32>>> {
        let mut hello = serde_json::to_vec(&proto::Hello { version: proto::VERSION, tail_offsets: true })?;
        // Trailing JSON whitespace lets an aliased line-based core reply without changing holder compatibility.
        if platform::HOLDER_CAN_ALIAS_CORE {
            hello.push(b'\n');
        }
        std::io::Write::write_all(&mut stream, &proto::frame(proto::HELLO, 0, &hello))?;
        let mut reader = BufReader::with_capacity(64 << 10, stream);
        if platform::HOLDER_CAN_ALIAS_CORE && reader.fill_buf()?.starts_with(b"{") {
            return Ok(None);
        }
        let welcome: proto::Welcome = match proto::read(&mut reader)? {
            Some((proto::WELCOME, _, payload)) => proto::parse(&payload)?,
            _ => return Err(io::Error::other("holder sent no welcome")),
        };
        if expected_instance.is_some_and(|instance| instance != welcome.instance) {
            return Ok(None);
        }
        let mut tails = HashMap::new();
        for _ in &welcome.terminals {
            match proto::read(&mut reader)? {
                Some((proto::TAIL, id, bytes)) => tails.insert(id, bytes),
                _ => return Err(io::Error::other("holder sent no tail")),
            };
        }
        drop(answered);
        let (bye, bye_rx) = mpsc::channel();
        let build = crate::client::build_id();
        let current = platform::holder_current(
            &welcome.build,
            &build,
            welcome.draining,
            self.login_session,
            welcome.login_session,
        );
        if welcome.build == build && self.login_session.is_some() && welcome.login_session.is_none() {
            let _ = writeln!(
                io::stderr(),
                "core: holder {} login identity unavailable; retaining build eligibility",
                welcome.pid
            );
        }
        if require_current && !current {
            io::Write::write_all(reader.get_mut(), &proto::frame(proto::DRAIN, 0, &[]))?;
            return Err(io::Error::other(format!(
                "holder build {} / login {:?} is not current for core build {build} / login {:?} (draining={})",
                welcome.build, welcome.login_session, self.login_session, welcome.draining
            )));
        }
        let (writer, frames) = mpsc::channel::<Vec<u8>>();
        let mut socket = reader.get_ref().try_clone()?;
        std::thread::spawn(move || {
            for frame in frames {
                if io::Write::write_all(&mut socket, &frame).is_err() {
                    break;
                }
            }
        });
        let link =
            Link { writer, pid: welcome.pid, instance: welcome.instance.clone(), current, bye, bye_rx: Some(bye_rx) };
        if !current {
            // Another build/login or already draining: retain its programs, take no new work.
            link.send(&proto::frame(proto::DRAIN, 0, &[]));
        }
        let (adopted, nudge) = {
            let mut st = self.lock();
            st.disconnected.remove(&welcome.instance);
            st.reg.holder_pids.insert(welcome.instance.clone(), welcome.pid);
            st.holders.push(link);
            let adopted = self.adopt(&mut st, &welcome, tails);
            self.save(&st);
            adopted
        };
        for &id in &adopted {
            self.reconcile_resume(id);
        }
        let core = self.clone();
        let (instance, path) = (welcome.instance, path.to_path_buf());
        std::thread::spawn(move || core.read_holder(reader, instance, path));
        if !nudge.is_empty() {
            let core = self.clone();
            std::thread::spawn(move || core.nudge(nudge));
        }
        Ok(Some(adopted))
    }
}
