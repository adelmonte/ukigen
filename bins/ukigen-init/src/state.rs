//! Process-wide state (PID 1 has exactly one of everything).

use std::collections::{HashMap, HashSet};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};

use crate::blkinfo::BlkInfo;
use crate::cmdline::Cmdline;
use crate::config::Config;
use crate::devref::{DeviceRef, Uuid};
use crate::mapping::LuksMapping;
use crate::modules::Modules;
use crate::sync::{Event, WaitGroup};

pub const NEW_ROOT: &str = "/booster.root";

#[derive(Default)]
pub struct Devices {
    pub seen: HashSet<String>,
    pub processing: HashMap<String, WaitGroup>,
    pub processed: Vec<BlkInfo>,
}

#[derive(Default)]
pub struct Root {
    pub root: Option<DeviceRef>,
    pub resume: Option<DeviceRef>,
    pub autodiscovery: bool,
    pub autodiscovery_flags: libc::c_ulong,
    pub active_esp: Option<Uuid>,
}

pub struct State {
    pub config: Config,
    pub modules: Modules,
    pub cmd: OnceLock<Cmdline>,
    pub devices: Mutex<Devices>,
    pub device_ready: Condvar,
    pub pending: Mutex<Vec<BlkInfo>>,
    pub root: Mutex<Root>,
    pub luks: Mutex<Vec<LuksMapping>>,
    pub root_mounted: Event,
    pub root_mounting: Mutex<()>,
}

static STATE: OnceLock<State> = OnceLock::new();

pub fn init(config: Config, aliases: Vec<(String, String)>) {
    let _ = STATE.set(State {
        config,
        modules: Modules::new(aliases),
        cmd: OnceLock::new(),
        devices: Mutex::new(Devices::default()),
        device_ready: Condvar::new(),
        pending: Mutex::new(Vec::new()),
        root: Mutex::new(Root::default()),
        luks: Mutex::new(Vec::new()),
        root_mounted: Event::new(),
        root_mounting: Mutex::new(()),
    });
}

pub fn st() -> &'static State {
    STATE.get().expect("state initialized")
}

static EMPTY_CMD: OnceLock<Cmdline> = OnceLock::new();

impl State {
    pub fn cmd(&self) -> &Cmdline {
        self.cmd.get().unwrap_or_else(|| EMPTY_CMD.get_or_init(Cmdline::default))
    }
    pub fn devices(&self) -> MutexGuard<'_, Devices> {
        self.devices.lock().unwrap()
    }
}

pub fn try_st() -> Option<&'static State> {
    STATE.get()
}
