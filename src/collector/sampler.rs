use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

use super::kernel_trace::KernelTrace;
use super::models::{DiskStat, ProcStat, Snapshot};
use super::pdh::Pdh;
use super::{hardware, network, process_list};
use crate::win::{self, LocalTime};

const CPU_UTILITY: &str = r"\Processor Information(_Total)\% Processor Utility";
const PAGES_INPUT: &str = r"\Memory\Pages Input/sec";
const DISK_IDLE: &str = r"\PhysicalDisk(*)\% Idle Time";
const DISK_READ: &str = r"\PhysicalDisk(*)\Disk Read Bytes/sec";
const DISK_WRITE: &str = r"\PhysicalDisk(*)\Disk Write Bytes/sec";
const DISK_LATENCY: &str = r"\PhysicalDisk(*)\Avg. Disk sec/Transfer";
const GPU_ENGINE: &str = r"\GPU Engine(*)\Utilization Percentage";
const GPU_MEMORY: &str = r"\GPU Process Memory(*)\Dedicated Usage";

/// Produz um Snapshot por segundo, em uma thread própria.
pub struct Sampler {
    trace: Arc<KernelTrace>,
    /// Ao ser descartado, encerra a thread de coleta.
    _stop: Sender<()>,
}

impl Sampler {
    /// `sampled` é chamado na thread de coleta.
    pub fn start(sampled: impl Fn(Snapshot) + Send + 'static) -> Self {
        let trace = Arc::new(KernelTrace::default());
        let (stop, stopped) = mpsc::channel::<()>();
        let worker_trace = trace.clone();
        std::thread::spawn(move || {
            hardware::start();
            worker_trace.start();
            let mut worker = Worker::new(worker_trace);
            while stopped.recv_timeout(Duration::from_secs(1)) == Err(RecvTimeoutError::Timeout) {
                // Falha transitória: tenta de novo no próximo ciclo.
                if let Ok(snapshot) = worker.sample() {
                    sampled(snapshot);
                }
            }
            // Cobre o caso de o app fechar enquanto o rastreamento ainda estava iniciando.
            worker.trace.stop();
        });
        Self { trace, _stop: stop }
    }

    pub fn trace(&self) -> &KernelTrace {
        &self.trace
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.trace.stop();
    }
}

struct LastNet {
    luid: u64,
    sent: u64,
    received: u64,
}

struct Network {
    name: String,
    link_bps: f64,
    sent: f64,
    received: f64,
}

#[derive(Default)]
struct Gpu {
    total: f64,
    /// Percentual e mecanismo mais usado por processo.
    by_pid: HashMap<i32, (f64, String)>,
}

struct Worker {
    trace: Arc<KernelTrace>,
    pdh: Pdh,
    clock: Instant,
    /// A hora de criação evita confundir processos quando o Windows reutiliza um PID.
    cpu_times: HashMap<(i32, i64), i64>,
    last_net: Option<LastNet>,
    tick: u32,
    processors: f64,
}

impl Worker {
    fn new(trace: Arc<KernelTrace>) -> Self {
        let pdh = Pdh::new(&[
            CPU_UTILITY,
            PAGES_INPUT,
            DISK_IDLE,
            DISK_READ,
            DISK_WRITE,
            DISK_LATENCY,
            GPU_ENGINE,
            GPU_MEMORY,
        ]);
        let mut worker = Self {
            trace,
            pdh,
            clock: Instant::now(),
            cpu_times: HashMap::new(),
            last_net: None,
            tick: 0,
            processors: win::processor_count().into(),
        };
        // Referência inicial para calcular as diferenças.
        let _ = worker.read_processes(1.0, &Gpu::default(), &HashMap::new());
        worker.read_network(1.0);
        worker.trace.drain();
        worker
    }

    fn sample(&mut self) -> Result<Snapshot, String> {
        let seconds = self.clock.elapsed().as_secs_f64().max(0.001);
        self.clock = Instant::now();
        self.pdh.collect();
        let (disk_io, net_io) = self.trace.drain();
        self.tick += 1;
        if self.tick.is_multiple_of(30) && self.trace.is_running() {
            self.trace.refresh_environment();
        }

        let mut memory = MEMORYSTATUSEX { dwLength: size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
        // SAFETY: a estrutura informa o próprio tamanho; em caso de falha, continua zerada.
        let _ = unsafe { GlobalMemoryStatusEx(&mut memory) };

        let engines = self.pdh.read(GPU_ENGINE);
        let gpu = summarize_gpu(&engines);
        let mut gpu_memory: HashMap<i32, i64> = HashMap::new();
        for (instance, bytes) in self.pdh.read(GPU_MEMORY) {
            *gpu_memory.entry(parse_pid(&instance)).or_default() += bytes as i64;
        }
        let net = self.read_network(seconds);

        Ok(Snapshot {
            time: LocalTime::now(),
            seconds,
            cpu_percent: self.pdh.read_single(CPU_UTILITY).clamp(0.0, 100.0),
            memory_total: memory.ullTotalPhys,
            memory_available: memory.ullAvailPhys,
            commit_limit: memory.ullTotalPageFile,
            commit_used: memory.ullTotalPageFile.saturating_sub(memory.ullAvailPageFile),
            pages_input_per_sec: self.pdh.read_single(PAGES_INPUT),
            disks: self.read_disks(),
            has_gpu: !engines.is_empty(),
            gpu_percent: gpu.total,
            adapter_name: net.name,
            link_bps: net.link_bps,
            net_sent_bps: net.sent,
            net_received_bps: net.received,
            processes: self.read_processes(seconds, &gpu, &gpu_memory)?,
            disk_io,
            net_io,
        })
    }

    fn read_disks(&self) -> Vec<DiskStat> {
        let map = |path| self.pdh.read(path).into_iter().collect::<HashMap<String, f64>>();
        let (read, write, latency) = (map(DISK_READ), map(DISK_WRITE), map(DISK_LATENCY));
        let get = |map: &HashMap<String, f64>, instance: &str| map.get(instance).copied().unwrap_or(0.0);
        let mut disks: Vec<DiskStat> = map(DISK_IDLE)
            .into_iter()
            .filter_map(|(instance, idle)| {
                let (number, name) = parse_disk(&instance)?;
                Some(DiskStat {
                    number,
                    name,
                    busy_percent: (100.0 - idle).clamp(0.0, 100.0),
                    read_bps: get(&read, &instance),
                    write_bps: get(&write, &instance),
                    latency_ms: get(&latency, &instance) * 1000.0,
                })
            })
            .collect();
        disks.sort_by_key(|d| d.number);
        disks
    }

    fn read_processes(
        &mut self,
        seconds: f64,
        gpu: &Gpu,
        gpu_memory: &HashMap<i32, i64>,
    ) -> Result<BTreeMap<i32, ProcStat>, String> {
        let mut result = BTreeMap::new();
        let mut times = HashMap::new();
        for p in process_list::read()? {
            let key = (p.pid, p.create_time);
            times.insert(key, p.cpu_time);
            let used = self.cpu_times.get(&key).map_or(0, |previous| (p.cpu_time - previous).max(0));
            let (gpu_percent, gpu_engine) = gpu.by_pid.get(&p.pid).cloned().unwrap_or_default();
            result.insert(
                p.pid,
                ProcStat {
                    pid: p.pid,
                    name: p.name,
                    cpu_percent: (used as f64 / 1e7 / seconds / self.processors * 100.0).min(100.0),
                    working_set: p.private_working_set,
                    private_bytes: p.private_bytes,
                    gpu_percent,
                    gpu_engine,
                    gpu_memory: gpu_memory.get(&p.pid).copied().unwrap_or(0),
                },
            );
        }
        self.cpu_times = times;
        Ok(result)
    }

    fn read_network(&mut self, seconds: f64) -> Network {
        let Some(adapter) = network::main_adapter() else {
            self.last_net = None;
            return Network { name: "Sem conexão".to_string(), link_bps: 0.0, sent: 0.0, received: 0.0 };
        };
        let (mut sent, mut received) = (0.0, 0.0);
        if let Some(last) = self.last_net.as_ref().filter(|last| last.luid == adapter.luid) {
            sent = adapter.sent.saturating_sub(last.sent) as f64 / seconds;
            received = adapter.received.saturating_sub(last.received) as f64 / seconds;
        }
        self.last_net = Some(LastNet { luid: adapter.luid, sent: adapter.sent, received: adapter.received });
        Network { name: adapter.name, link_bps: adapter.link_bps, sent, received }
    }
}

/// Instância no formato "0 C: D:".
fn parse_disk(instance: &str) -> Option<(i32, String)> {
    let (number, name) = instance.split_once(' ').unwrap_or((instance, ""));
    let number = number.parse().ok()?;
    Some((number, if name.is_empty() { format!("Disco {number}") } else { name.to_string() }))
}

/// Instância no formato pid_123_luid_0x0_0x1_phys_0_eng_3_engtype_3D.
fn parse_pid(instance: &str) -> i32 {
    instance.split('_').nth(1).and_then(|pid| pid.parse().ok()).unwrap_or(-1)
}

/// Como no Gerenciador de Tarefas, o uso da GPU é o do mecanismo mais ocupado, não a soma.
fn summarize_gpu(engines: &[(String, f64)]) -> Gpu {
    let mut by_engine: HashMap<&str, f64> = HashMap::new();
    let mut by_pid: HashMap<i32, (f64, &str)> = HashMap::new();
    for (instance, value) in engines {
        let engine = instance.find("_luid_").map_or(instance.as_str(), |i| &instance[i..]);
        let kind = instance.split_once("_engtype_").map_or("", |x| x.1);
        *by_engine.entry(engine).or_default() += value;
        let top = by_pid.entry(parse_pid(instance)).or_insert((*value, kind));
        if *value > top.0 {
            *top = (*value, kind);
        }
    }
    Gpu {
        total: by_engine.into_values().fold(0.0, f64::max).clamp(0.0, 100.0),
        by_pid: by_pid.into_iter().map(|(pid, (value, kind))| (pid, (value.min(100.0), kind.to_string()))).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_disk_instances() {
        assert_eq!(parse_disk("0 C: D:"), Some((0, "C: D:".to_string())));
        assert_eq!(parse_disk("3"), Some((3, "Disco 3".to_string())));
        assert_eq!(parse_disk("_Total"), None);
    }

    #[test]
    fn gpu_usage_is_the_busiest_engine() {
        let engine = |pid: i32, engine: i32, kind: &str, value: f64| {
            (format!("pid_{pid}_luid_0x0_0x1_phys_0_eng_{engine}_engtype_{kind}"), value)
        };
        let gpu =
            summarize_gpu(&[engine(1, 0, "3D", 30.0), engine(2, 0, "3D", 20.0), engine(1, 3, "VideoDecode", 40.0)]);
        assert_eq!(gpu.total, 50.0);
        assert_eq!(gpu.by_pid[&1], (40.0, "VideoDecode".to_string()));
        assert_eq!(gpu.by_pid[&2], (20.0, "3D".to_string()));
    }
}
