//! Modelos e temperaturas dos componentes. Roda em thread própria: a consulta a um disco
//! travado pode demorar e não deve atrasar a coleta principal.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Once, RwLock};
use std::time::Duration;

use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_QWORD, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::HSTRING;

use super::models::{Resource, Snapshot};
use super::temperatures;
use super::wmi_query::{self, CIMV2, Item, STORAGE};
use crate::text::{fixed0, fixed1, trimmed1};
use crate::win::from_wide;

#[derive(Clone, Debug, Default)]
pub struct HardwareInfo {
    /// Nome curto, para o painel.
    pub model: String,
    /// Descrição completa, uma linha por dispositivo.
    pub details: String,
    pub celsius: Option<f64>,
    /// A partir daqui a temperatura merece atenção.
    pub temperature_limit: f64,
    pub health_problem: &'static str,
}

impl HardwareInfo {
    pub fn temperature_text(&self) -> String {
        self.celsius.map(|c| format!("{} °C", fixed0(c))).unwrap_or_default()
    }
}

struct Disk {
    model: String,
    kind: String,
    limit: f64,
    health_problem: &'static str,
}

struct Gpu {
    name: String,
    details: String,
}

#[derive(Default)]
struct Models {
    cpu: String,
    cpu_details: String,
    memory: String,
    disks: HashMap<i32, Disk>,
    gpus: Vec<Gpu>,
    /// Nome da conexão → modelo da placa.
    adapters: HashMap<String, String>,
}

#[derive(Default)]
struct Temperatures {
    disks: HashMap<i32, f64>,
    gpus: Vec<(String, f64)>,
}

const GPU_LIMIT: f64 = 85.0;
const TEMPERATURE_INTERVAL: Duration = Duration::from_secs(5);
const MODELS_EVERY: u32 = 60; // a cada 5 minutos: discos USB e estado de saúde mudam

static MODELS: LazyLock<RwLock<Arc<Models>>> = LazyLock::new(Default::default);
static TEMPERATURES: LazyLock<RwLock<Arc<Temperatures>>> = LazyLock::new(Default::default);

pub fn start() {
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        std::thread::spawn(|| {
            for tick in (0..MODELS_EVERY).cycle() {
                if tick == 0 {
                    *MODELS.write().unwrap() = Arc::new(read_models());
                }
                let models = MODELS.read().unwrap().clone();
                let readings = Temperatures {
                    gpus: temperatures::read_gpus(),
                    disks: models.disks.keys().filter_map(|&n| Some((n, temperatures::read_disk(n)?))).collect(),
                };
                *TEMPERATURES.write().unwrap() = Arc::new(readings);
                std::thread::sleep(TEMPERATURE_INTERVAL);
            }
        });
    });
}

pub fn get(resource: Resource, snapshot: &Snapshot) -> HardwareInfo {
    let models = MODELS.read().unwrap().clone();
    let temperatures = TEMPERATURES.read().unwrap().clone();
    let simple = |model: &str, details: &str| HardwareInfo {
        model: model.to_string(),
        details: details.to_string(),
        ..Default::default()
    };
    match resource {
        Resource::Cpu => simple(&models.cpu, &models.cpu_details),
        Resource::Memory => simple(&models.memory, &models.memory),
        Resource::Network => {
            let adapter = models.adapters.get(&snapshot.adapter_name).map_or("", String::as_str);
            simple(adapter, adapter)
        }
        Resource::Disk(number) => {
            let Some(disk) = models.disks.get(&number) else { return HardwareInfo::default() };
            let celsius = temperatures.disks.get(&number).copied();
            HardwareInfo {
                model: disk.model.clone(),
                details: format!("{} · {}{}", disk.model, disk.kind, suffix(celsius)),
                celsius,
                temperature_limit: disk.limit,
                health_problem: disk.health_problem,
            }
        }
        Resource::Gpu => {
            let of = |name: &str| temperatures.gpus.iter().filter(|t| t.0 == name).map(|t| t.1).max_by(f64::total_cmp);
            let join = |items: Vec<String>, separator: &str| items.join(separator);
            HardwareInfo {
                model: join(models.gpus.iter().map(|g| g.name.clone()).collect(), " + "),
                details: join(models.gpus.iter().map(|g| g.details.clone() + &suffix(of(&g.name))).collect(), "\n"),
                celsius: models.gpus.iter().filter_map(|g| of(&g.name)).max_by(f64::total_cmp),
                temperature_limit: GPU_LIMIT,
                health_problem: "",
            }
        }
    }
}

fn suffix(celsius: Option<f64>) -> String {
    celsius.map(|c| format!(" · {} °C", fixed0(c))).unwrap_or_default()
}

fn read_models() -> Models {
    let query = |namespace, text| wmi_query::query(namespace, text).unwrap_or_default();

    let cpus =
        query(CIMV2, "SELECT Name, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed FROM Win32_Processor");
    let (cpu, cpu_details) = cpus.first().map_or_else(Default::default, |x| {
        let name = x.text("Name");
        let details = format!(
            "{name} · {} núcleos, {} threads · {} GHz",
            x.text("NumberOfCores"),
            x.text("NumberOfLogicalProcessors"),
            fixed1(x.number("MaxClockSpeed") / 1000.0)
        );
        (name, details)
    });

    let sticks = query(CIMV2, "SELECT Capacity, ConfiguredClockSpeed, SMBIOSMemoryType FROM Win32_PhysicalMemory");
    let memory = sticks.first().map_or(String::new(), |first| {
        let kind = match first.integer("SMBIOSMemoryType") {
            Some(24) => "DDR3",
            Some(26) => "DDR4",
            Some(30) => "LPDDR4",
            Some(34) => "DDR5",
            Some(35) => "LPDDR5",
            _ => "RAM",
        };
        let bytes: f64 = sticks.iter().map(|s| s.number("Capacity")).sum();
        format!(
            "{} GB {kind} · {} MT/s · {} módulo(s)",
            fixed0(bytes / f64::from(1 << 30)),
            fixed0(first.number("ConfiguredClockSpeed")),
            sticks.len()
        )
    });

    let mut disks = HashMap::new();
    for item in
        query(STORAGE, "SELECT DeviceId, FriendlyName, MediaType, BusType, Size, HealthStatus FROM MSFT_PhysicalDisk")
    {
        if let Some(number) = item.integer("DeviceId") {
            disks.entry(number as i32).or_insert_with(|| read_disk_model(&item));
        }
    }

    let video_memory = read_video_memory();
    let gpus = query(CIMV2, "SELECT Name, DriverVersion FROM Win32_VideoController")
        .iter()
        .map(|x| {
            let name = x.text("Name");
            let memory = video_memory
                .get(&name)
                .filter(|&&bytes| bytes > 0)
                .map(|&bytes| format!(" · {} GB", trimmed1(bytes as f64 / f64::from(1 << 30))))
                .unwrap_or_default();
            Gpu { details: format!("{name}{memory} · driver {}", x.text("DriverVersion")), name }
        })
        .collect();

    let mut adapters = HashMap::new();
    for x in query(CIMV2, "SELECT Name, NetConnectionID FROM Win32_NetworkAdapter WHERE NetConnectionID IS NOT NULL") {
        adapters.entry(x.text("NetConnectionID")).or_insert_with(|| x.text("Name"));
    }

    Models { cpu, cpu_details, memory, disks, gpus, adapters }
}

fn read_disk_model(item: &Item) -> Disk {
    let (media_type, bus_type) = (item.integer("MediaType"), item.integer("BusType"));
    let media = match media_type {
        Some(3) => "HD",
        Some(4) => "SSD",
        _ => "Disco",
    };
    let bus = match bus_type {
        Some(7) => " USB",
        Some(8) => " RAID",
        Some(11) => " SATA",
        Some(17) => " NVMe",
        _ => "",
    };
    let size = item.number("Size");
    let size = if size >= 1e12 { trimmed1(size / 1e12) + " TB" } else { fixed0(size / 1e9) + " GB" };
    Disk {
        model: item.text("FriendlyName"),
        kind: format!("{media}{bus} · {size}"),
        limit: match (media, bus_type) {
            ("HD", _) => 55.0,
            (_, Some(17)) => 75.0,
            _ => 65.0,
        },
        health_problem: match item.integer("HealthStatus") {
            Some(1) => "O Windows indica um alerta na saúde deste disco. Faça backup.",
            Some(2) => "O Windows indica que este disco está com defeito. Faça backup imediatamente.",
            _ => "",
        },
    }
}

/// O WMI limita a memória de vídeo a 4 GB; o registro tem o valor real.
fn read_video_memory() -> HashMap<String, u64> {
    const CLASS: &str = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    let mut result = HashMap::new();
    // As subchaves são numeradas a partir de 0000, uma por adaptador já instalado.
    for index in 0..100 {
        let key = HSTRING::from(format!(r"{CLASS}\{index:04}"));
        let mut name = [0u16; 256];
        let mut name_size = size_of_val(&name) as u32;
        let mut bytes = 0u64;
        let mut bytes_size = size_of::<u64>() as u32;
        // SAFETY: os tamanhos informados são os dos buffers.
        let found = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                &key,
                &HSTRING::from("DriverDesc"),
                RRF_RT_REG_SZ,
                None,
                Some(name.as_mut_ptr().cast()),
                Some(&mut name_size),
            )
            .is_ok()
                && RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    &key,
                    &HSTRING::from("HardwareInformation.qwMemorySize"),
                    RRF_RT_REG_QWORD,
                    None,
                    Some((&raw mut bytes).cast()),
                    Some(&mut bytes_size),
                )
                .is_ok()
        };
        if found {
            result.insert(from_wide(&name), bytes);
        }
    }
    result
}
