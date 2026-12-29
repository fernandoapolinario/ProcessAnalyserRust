use std::collections::BTreeMap;
use std::sync::Arc;

use crate::win::LocalTime;

/// Recurso exibido no painel esquerdo.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Resource {
    Cpu,
    Memory,
    /// Número do disco físico.
    Disk(i32),
    Gpu,
    Network,
}

impl Resource {
    /// Disco e rede dependem do rastreamento (ETW) para apontar processos.
    pub fn needs_trace(self) -> bool {
        matches!(self, Self::Disk(_) | Self::Network)
    }
}

#[derive(Clone, Debug, Default)]
pub struct DiskStat {
    pub number: i32,
    pub name: String,
    pub busy_percent: f64,
    pub read_bps: f64,
    pub write_bps: f64,
    pub latency_ms: f64,
}

#[derive(Clone, Debug, Default)]
pub struct ProcStat {
    pub pid: i32,
    pub name: String,
    pub cpu_percent: f64,
    /// RAM exclusiva do processo, sem páginas compartilhadas; pode ser somada entre processos.
    pub working_set: i64,
    pub private_bytes: i64,
    pub gpu_percent: f64,
    pub gpu_engine: String,
    pub gpu_memory: i64,
}

/// E/S física de um processo em um arquivo, durante um intervalo de coleta.
#[derive(Clone, Debug)]
pub struct DiskIo {
    pub pid: i32,
    pub disk: i32,
    pub file: Arc<str>,
    /// Gravação feita pelo kernel (cache) e atribuída ao último processo que escreveu no arquivo.
    pub via_cache: bool,
    pub read_bytes: i64,
    pub write_bytes: i64,
    pub service_ms: f64,
}

#[derive(Clone, Debug)]
pub struct NetIo {
    pub pid: i32,
    pub remote: String,
    pub sent: i64,
    pub received: i64,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub time: LocalTime,
    pub seconds: f64,

    pub cpu_percent: f64,

    pub memory_total: u64,
    pub memory_available: u64,
    pub commit_limit: u64,
    pub commit_used: u64,
    pub pages_input_per_sec: f64,

    pub disks: Vec<DiskStat>,

    pub has_gpu: bool,
    pub gpu_percent: f64,

    pub adapter_name: String,
    pub link_bps: f64,
    pub net_sent_bps: f64,
    pub net_received_bps: f64,

    pub processes: BTreeMap<i32, ProcStat>,
    pub disk_io: Vec<DiskIo>,
    pub net_io: Vec<NetIo>,
}

impl Snapshot {
    pub fn memory_percent(&self) -> f64 {
        if self.memory_total == 0 {
            return 0.0;
        }
        100.0 * self.memory_total.saturating_sub(self.memory_available) as f64 / self.memory_total as f64
    }

    /// Uso do link em full-duplex: vale a direção mais carregada.
    pub fn net_percent(&self) -> f64 {
        if self.link_bps <= 0.0 {
            return 0.0;
        }
        (self.net_sent_bps.max(self.net_received_bps) * 8.0 / self.link_bps * 100.0).min(100.0)
    }

    pub fn disk(&self, number: i32) -> Option<&DiskStat> {
        self.disks.iter().find(|d| d.number == number)
    }

    pub fn percent_of(&self, resource: Resource) -> f64 {
        match resource {
            Resource::Cpu => self.cpu_percent,
            Resource::Memory => self.memory_percent(),
            Resource::Gpu => self.gpu_percent,
            Resource::Network => self.net_percent(),
            Resource::Disk(number) => self.disk(number).map_or(0.0, |d| d.busy_percent),
        }
    }
}
