//! Sessão ETW do kernel: informa qual processo acessou qual arquivo no disco físico
//! e com qual endereço cada processo trafegou na rede. Exige administrador.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use windows::Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows::Win32::System::Diagnostics::Etw::*;
use windows::Win32::System::Performance::QueryPerformanceFrequency;
use windows::core::{GUID, HSTRING, PWSTR};

use super::models::{DiskIo, NetIo};
use super::{network, process_details, process_list};
use crate::win;

const SYSTEM_PID: i32 = 4;
const UNKNOWN_FILE: &str = "(arquivo não identificado)";
/// Nomes próprios, para não derrubar as sessões da versão em C# se as duas estiverem abertas.
const MAIN_SESSION: &str = "ProcessAnalyserRust-Kernel";
const RUNDOWN_SESSION: &str = "ProcessAnalyserRust-Rundown";

const PROCESS_EVENTS: GUID = GUID::from_u128(0x3d6fa8d0_fe05_11d0_9dda_00c04fd7ba7c);
const THREAD_EVENTS: GUID = GUID::from_u128(0x3d6fa8d1_fe05_11d0_9dda_00c04fd7ba7c);
const DISK_EVENTS: GUID = GUID::from_u128(0x3d6fa8d4_fe05_11d0_9dda_00c04fd7ba7c);
const FILE_EVENTS: GUID = GUID::from_u128(0x90cbdc39_4a3e_11d1_84f4_0000f80464e3);
const TCP_EVENTS: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);
const UDP_EVENTS: GUID = GUID::from_u128(0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80);

#[derive(Default)]
struct DiskTotals {
    read: i64,
    write: i64,
    ms: f64,
}

#[derive(Default)]
struct NetTotals {
    sent: i64,
    received: i64,
}

#[derive(PartialEq, Eq, Hash)]
struct DiskKey {
    pid: i32,
    disk: i32,
    file: Arc<str>,
    via_cache: bool,
}

/// Cabeçalho comum dos eventos, já independente das estruturas do Windows.
struct Event<'a> {
    provider: GUID,
    opcode: u8,
    version: u8,
    pid: i32,
    /// Contador de alta resolução (QPC).
    timestamp: i64,
    data: Payload<'a>,
}

/// Leitura segura dos campos: um evento menor que o esperado é ignorado.
#[derive(Clone, Copy)]
struct Payload<'a>(&'a [u8]);

impl<'a> Payload<'a> {
    fn bytes<const N: usize>(&self, offset: usize) -> Option<[u8; N]> {
        self.0.get(offset..offset + N)?.try_into().ok()
    }
    fn u32(&self, offset: usize) -> Option<u32> {
        self.bytes(offset).map(u32::from_le_bytes)
    }
    fn u64(&self, offset: usize) -> Option<u64> {
        self.bytes(offset).map(u64::from_le_bytes)
    }
    /// Portas vêm na ordem da rede.
    fn port(&self, offset: usize) -> Option<u16> {
        self.bytes(offset).map(u16::from_be_bytes)
    }
    fn wide(&self, offset: usize) -> Option<String> {
        let words: Vec<u16> = self.0.get(offset..)?.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        Some(win::from_wide(&words))
    }
    fn ansi(&self, offset: usize) -> Option<String> {
        let bytes = self.0.get(offset..)?;
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }
}

#[derive(Default)]
struct State {
    disk: HashMap<DiskKey, DiskTotals>,
    net: HashMap<(i32, SocketAddr), NetTotals>,
    file_names: HashMap<u64, Arc<str>>,
    last_writer: HashMap<u64, i32>,
    thread_owner: HashMap<u32, i32>,
    last_disk_event: HashMap<u32, i64>,
    local_addresses: HashSet<IpAddr>,
    /// Pares (\Device\HarddiskVolume3, C:).
    volumes: Vec<(String, String)>,
    ticks_per_ms: f64,
    unknown_file: Option<Arc<str>>,
}

impl State {
    /// Retorna nada quando o evento não interessa ou está incompleto.
    fn handle(&mut self, e: &Event) -> Option<()> {
        let d = e.data;
        match (e.provider, e.opcode) {
            (THREAD_EVENTS, 1 | 3) => {
                self.thread_owner.insert(d.u32(4)?, d.u32(0)? as i32);
            }
            (PROCESS_EVENTS, 1) => {
                process_details::remember_name(d.u32(8)? as i32, &process_image(d, e.version)?);
            }
            (FILE_EVENTS, 0 | 32 | 36) => {
                let key = d.u64(0)?;
                let name = self.to_dos_path(d.wide(8)?);
                if !name.is_empty() {
                    if e.opcode == 36 {
                        self.file_names.entry(key).or_insert_with(|| name.into());
                    } else {
                        self.file_names.insert(key, name.into());
                    }
                }
            }
            (FILE_EVENTS, 35) => {
                let key = d.u64(0)?;
                self.file_names.remove(&key);
                self.last_writer.remove(&key);
            }
            (FILE_EVENTS, 68) => {
                // A versão 2 traz a thread antes dos ponteiros do arquivo; da 3 em diante, depois.
                let (key, thread) = if e.version <= 2 { (32, 16) } else { (24, 32) };
                let pid = if e.pid >= 0 { e.pid } else { self.owner_of(d.u32(thread)?) };
                if pid > SYSTEM_PID {
                    self.last_writer.insert(d.u64(key)?, pid);
                }
            }
            (DISK_EVENTS, 10) => self.add_disk(e, false)?,
            (DISK_EVENTS, 11) => self.add_disk(e, true)?,
            (TCP_EVENTS | UDP_EVENTS, 10 | 26) => self.add_net(d, e.opcode == 26, true)?,
            (TCP_EVENTS | UDP_EVENTS, 11 | 27) => self.add_net(d, e.opcode == 27, false)?,
            _ => {}
        }
        Some(())
    }

    fn owner_of(&self, thread: u32) -> i32 {
        self.thread_owner.get(&thread).copied().unwrap_or(-1)
    }

    fn add_disk(&mut self, e: &Event, is_write: bool) -> Option<()> {
        let d = e.data;
        let (disk, size, file_key) = (d.u32(0)?, d.u32(8)?, d.u64(24)?);
        let elapsed = d.u64(40)? as i64;
        // O cabeçalho não traz o processo certo: vale o dono da thread que pediu a operação.
        let mut pid = self.owner_of(d.u32(48)?);

        let file = match self.file_names.get(&file_key) {
            Some(name) => name.clone(),
            None => self.unknown_file.get_or_insert_with(|| UNKNOWN_FILE.into()).clone(),
        };

        // Gravações comuns ficam no cache e quem grava no disco é o processo System.
        // Apontamos o processo que de fato escreveu no arquivo. Metadados do NTFS
        // ($Mft, $LogFile...) servem a todos os processos e continuam como System.
        let mut via_cache = false;
        if is_write
            && pid <= SYSTEM_PID
            && !file.contains(r":\$")
            && let Some(&writer) = self.last_writer.get(&file_key)
        {
            pid = writer;
            via_cache = true;
        }

        // Com operações em fila, o tempo decorrido inclui a espera pelas anteriores. O tempo
        // de serviço conta só a partir do término da última operação do mesmo disco.
        let previous = self.last_disk_event.insert(disk, e.timestamp);
        let service = previous.map_or(elapsed, |last| elapsed.min(e.timestamp - last)).max(0);

        let totals = self.disk.entry(DiskKey { pid, disk: disk as i32, file, via_cache }).or_default();
        *(if is_write { &mut totals.write } else { &mut totals.read }) += i64::from(size);
        totals.ms += service as f64 / self.ticks_per_ms;
        Some(())
    }

    fn add_net(&mut self, d: Payload, is_v6: bool, is_sent: bool) -> Option<()> {
        let (pid, size) = (d.u32(0)? as i32, d.u32(4)?);
        let (destination, source, ports): (IpAddr, IpAddr, usize) = if is_v6 {
            (Ipv6Addr::from(d.bytes::<16>(8)?).into(), Ipv6Addr::from(d.bytes::<16>(24)?).into(), 40)
        } else {
            (Ipv4Addr::from(d.bytes::<4>(8)?).into(), Ipv4Addr::from(d.bytes::<4>(12)?).into(), 16)
        };
        if source.is_loopback() || destination.is_loopback() {
            return None;
        }
        // Em alguns eventos de recebimento a origem é a máquina remota.
        let destination_is_local = self.local_addresses.contains(&destination);
        if destination_is_local && self.local_addresses.contains(&source) {
            return None;
        }
        let remote = if destination_is_local {
            SocketAddr::new(source, d.port(ports + 2)?)
        } else {
            SocketAddr::new(destination, d.port(ports)?)
        };
        let totals = self.net.entry((pid, remote)).or_default();
        *(if is_sent { &mut totals.sent } else { &mut totals.received }) += i64::from(size);
        Some(())
    }

    /// O kernel informa \Device\HarddiskVolume3\pasta; o usuário conhece C:\pasta.
    fn to_dos_path(&self, path: String) -> String {
        for (device, drive) in &self.volumes {
            if let Some(rest) = path.strip_prefix(device.as_str())
                && (rest.is_empty() || rest.starts_with('\\'))
            {
                return format!("{drive}{rest}");
            }
        }
        match path.strip_prefix(r"\Device\Mup\") {
            Some(share) => format!(r"\\{share}"),
            None => path,
        }
    }
}

/// Nome do executável no evento de início de processo. Fica depois do SID do usuário, de tamanho variável.
fn process_image(d: Payload, version: u8) -> Option<String> {
    let user = if version >= 4 { 36 } else { 32 };
    let sid_size = match d.u32(user)? {
        0 => 4,
        // TOKEN_USER (dois ponteiros) seguido do SID: 8 bytes mais 4 por subautoridade.
        _ => 16 + 8 + 4 * usize::from(*d.0.get(user + 17)?),
    };
    d.ansi(user + sid_size)
}

fn read_volumes() -> Vec<(String, String)> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .filter_map(|i| {
            let drive = format!("{}:", (b'A' + i) as char);
            let mut buffer = [0u16; 1024];
            let length = unsafe { QueryDosDeviceW(&HSTRING::from(&drive), Some(&mut buffer)) };
            (length > 0).then(|| (win::from_wide(&buffer), drive))
        })
        .collect()
}

/// Estrutura do ETW com espaço para o nome da sessão logo em seguida.
#[repr(C)]
struct Properties {
    base: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

impl Properties {
    fn new() -> Self {
        let mut base = EVENT_TRACE_PROPERTIES::default();
        base.Wnode.BufferSize = size_of::<Self>() as u32;
        base.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        base.Wnode.ClientContext = 1; // relógio QPC
        base.LoggerNameOffset = std::mem::offset_of!(Self, name) as u32;
        Self { base, name: [0; 128] }
    }
}

fn stop_session(name: &str) {
    let mut properties = Properties::new();
    // SAFETY: a estrutura informa o próprio tamanho; se a sessão não existir, a chamada só retorna erro.
    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            &HSTRING::from(name),
            &raw mut properties.base,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

fn start_session(name: &str, flags: EVENT_TRACE_FLAG) -> Result<(), String> {
    // Uma execução encerrada à força deixa a sessão aberta no kernel.
    stop_session(name);
    let mut properties = Properties::new();
    properties.base.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
    properties.base.EnableFlags = flags;
    properties.base.BufferSize = 64; // KB
    properties.base.MinimumBuffers = 64;
    properties.base.MaximumBuffers = 1024; // até 64 MB
    properties.base.FlushTimer = 1;
    let mut handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: há espaço para o nome depois da estrutura, como a função exige.
    check(unsafe { StartTraceW(&mut handle, &HSTRING::from(name), &raw mut properties.base) })
}

fn check(result: WIN32_ERROR) -> Result<(), String> {
    if result == ERROR_SUCCESS { Ok(()) } else { Err(result.to_hresult().message().trim().to_string()) }
}

/// Lê os eventos da sessão até ela terminar. Bloqueia a thread atual.
fn process_events(name: &str, state: &Mutex<State>) -> Result<(), String> {
    let mut name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut log = EVENT_TRACE_LOGFILEW { LoggerName: PWSTR(name.as_mut_ptr()), ..Default::default() };
    log.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    log.Anonymous2.EventRecordCallback = Some(on_event);
    log.Context = std::ptr::from_ref(state).cast_mut().cast::<c_void>();
    // SAFETY: `name` e `state` vivem até ProcessTrace retornar, e os callbacks só ocorrem dentro dele.
    unsafe {
        let handle = OpenTraceW(&mut log);
        if handle.Value == u64::MAX {
            return Err(windows::core::Error::from_thread().message().trim().to_string());
        }
        let result = ProcessTrace(&[handle], None, None);
        let _ = CloseTrace(handle);
        check(result)
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: o ETW entrega um registro válido, e o contexto é o Mutex informado em process_events.
    let (record, state) = unsafe { (&*record, &*(*record).UserContext.cast::<Mutex<State>>()) };
    let data = if record.UserData.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(record.UserData.cast::<u8>(), record.UserDataLength.into()) }
    };
    let header = &record.EventHeader;
    lock(state).handle(&Event {
        provider: header.ProviderId,
        opcode: header.EventDescriptor.Opcode,
        version: header.EventDescriptor.Version,
        pid: header.ProcessId as i32,
        timestamp: header.TimeStamp,
        data: Payload(data),
    });
}

/// Um pânico não pode atravessar o callback do Windows; por isso o envenenamento é ignorado.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Default)]
struct Status {
    active: bool,
    error: Option<String>,
}

#[derive(Default)]
pub struct KernelTrace {
    state: Arc<Mutex<State>>,
    status: Arc<Mutex<Status>>,
}

impl KernelTrace {
    pub fn error(&self) -> Option<String> {
        lock(&self.status).error.clone()
    }

    pub fn is_running(&self) -> bool {
        let status = lock(&self.status);
        status.active && status.error.is_none()
    }

    pub fn start(&self) {
        if !win::is_elevated() {
            lock(&self.status).error = Some("Sem privilégios de administrador".to_string());
            return;
        }

        let mut frequency = 0;
        // SAFETY: nunca falha em versões atuais do Windows.
        let _ = unsafe { QueryPerformanceFrequency(&mut frequency) };
        lock(&self.state).ticks_per_ms = frequency.max(1) as f64 / 1000.0;
        self.refresh_environment();

        let flags = EVENT_TRACE_FLAG_PROCESS
            | EVENT_TRACE_FLAG_THREAD // necessário para ligar a E/S ao processo
            | EVENT_TRACE_FLAG_DISK_IO
            | EVENT_TRACE_FLAG_DISK_FILE_IO // nomes de arquivos
            | EVENT_TRACE_FLAG_FILE_IO_INIT // quem escreveu, antes de passar pelo cache
            | EVENT_TRACE_FLAG_NETWORK_TCPIP;
        if let Err(error) = start_session(MAIN_SESSION, flags) {
            lock(&self.status).error = Some(error);
            return;
        }
        lock(&self.status).active = true;

        // Threads que já existiam; as novas chegam pelos eventos.
        if let Ok(processes) = process_list::read() {
            let mut state = lock(&self.state);
            for p in processes {
                for thread in p.threads {
                    state.thread_owner.entry(thread).or_insert(p.pid);
                }
            }
        }

        let (state, status) = (self.state.clone(), self.status.clone());
        std::thread::spawn(move || {
            let error = process_events(MAIN_SESSION, &state).err();
            let mut status = lock(&status);
            // Se fomos nós que encerramos a sessão, `active` já é falso.
            if status.active {
                status.error = Some(error.unwrap_or_else(|| "A sessão de rastreamento foi encerrada".to_string()));
            }
        });
        let state = self.state.clone();
        // Se falhar, só arquivos já abertos ficam sem nome.
        std::thread::spawn(move || load_open_file_names(&state));
    }

    /// Atualiza o que pode mudar com o app aberto: endereços desta máquina e letras de unidade.
    pub fn refresh_environment(&self) {
        let (addresses, volumes) = (network::local_addresses(), read_volumes());
        let mut state = lock(&self.state);
        if let Some(addresses) = addresses {
            state.local_addresses = addresses;
        }
        state.volumes = volumes;
    }

    /// Retorna o que foi acumulado desde a última chamada e zera os totais.
    pub fn drain(&self) -> (Vec<DiskIo>, Vec<NetIo>) {
        let (disk, net) = {
            let mut state = lock(&self.state);
            (std::mem::take(&mut state.disk), std::mem::take(&mut state.net))
        };
        let disk = disk.into_iter().map(|(key, totals)| DiskIo {
            pid: key.pid,
            disk: key.disk,
            file: key.file,
            via_cache: key.via_cache,
            read_bytes: totals.read,
            write_bytes: totals.write,
            service_ms: totals.ms,
        });
        let net = net.into_iter().map(|((pid, remote), totals)| NetIo {
            pid,
            remote: remote.to_string(),
            sent: totals.sent,
            received: totals.received,
        });
        (disk.collect(), net.collect())
    }

    pub fn stop(&self) {
        if std::mem::take(&mut lock(&self.status).active) {
            stop_session(MAIN_SESSION);
        }
    }
}

impl Drop for KernelTrace {
    fn drop(&mut self) {
        self.stop();
    }
}

/// O kernel só lista os arquivos já abertos quando uma sessão termina. Por isso abrimos
/// uma segunda sessão curta apenas para receber essa lista.
fn load_open_file_names(state: &Mutex<State>) {
    if start_session(RUNDOWN_SESSION, EVENT_TRACE_FLAG_DISK_FILE_IO).is_err() {
        return;
    }
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(500));
        stop_session(RUNDOWN_SESSION);
    });
    let _ = process_events(RUNDOWN_SESSION, state);
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE_KEY: u64 = 0xFFFF_A001_0000_0010;

    fn state() -> State {
        State {
            ticks_per_ms: 10.0,
            volumes: vec![
                (r"\Device\HarddiskVolume1".into(), "D:".into()),
                (r"\Device\HarddiskVolume12".into(), "C:".into()),
            ],
            local_addresses: HashSet::from(["192.168.0.2".parse().unwrap()]),
            ..Default::default()
        }
    }

    fn send(state: &mut State, provider: GUID, opcode: u8, pid: i32, timestamp: i64, data: &[u8]) {
        state.handle(&Event { provider, opcode, version: 3, pid, timestamp, data: Payload(data) });
    }

    fn name_event(path: &str) -> Vec<u8> {
        let mut data = FILE_KEY.to_le_bytes().to_vec();
        data.extend(path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        data
    }

    fn disk_event(size: u32, elapsed: u64, thread: u32) -> Vec<u8> {
        let mut data = vec![0u8; 52];
        data[8..12].copy_from_slice(&size.to_le_bytes());
        data[24..32].copy_from_slice(&FILE_KEY.to_le_bytes());
        data[40..48].copy_from_slice(&elapsed.to_le_bytes());
        data[48..52].copy_from_slice(&thread.to_le_bytes());
        data
    }

    fn write_event() -> Vec<u8> {
        let mut data = vec![0u8; 44];
        data[24..32].copy_from_slice(&FILE_KEY.to_le_bytes());
        data
    }

    #[test]
    fn links_disk_reads_to_process_and_file() {
        let mut s = state();
        send(&mut s, THREAD_EVENTS, 3, 0, 0, &[100u32.to_le_bytes(), 7u32.to_le_bytes()].concat());
        send(&mut s, FILE_EVENTS, 0, 0, 0, &name_event(r"\Device\HarddiskVolume12\a\b.txt"));
        send(&mut s, DISK_EVENTS, 10, -1, 1000, &disk_event(4096, 50, 7));
        // Pedida há 80 ticks, mas o disco só ficou livre há 20.
        send(&mut s, DISK_EVENTS, 10, -1, 1020, &disk_event(4096, 80, 7));

        assert_eq!(s.disk.len(), 1);
        let (key, totals) = s.disk.iter().next().unwrap();
        assert_eq!((key.pid, &*key.file, key.via_cache), (100, r"C:\a\b.txt", false));
        assert_eq!((totals.read, totals.write, totals.ms), (8192, 0, 7.0));
    }

    #[test]
    fn cached_writes_belong_to_last_writer_except_ntfs_metadata() {
        for (path, pid, via_cache) in [("dados.bin", 55, true), ("$LogFile", 4, false)] {
            let mut s = state();
            s.thread_owner.insert(9, SYSTEM_PID);
            send(&mut s, FILE_EVENTS, 32, 0, 0, &name_event(&format!(r"\Device\HarddiskVolume12\{path}")));
            send(&mut s, FILE_EVENTS, 68, 55, 0, &write_event());
            send(&mut s, DISK_EVENTS, 11, -1, 10, &disk_event(512, 10, 9));
            let key = s.disk.keys().next().unwrap();
            assert_eq!((key.pid, key.via_cache), (pid, via_cache), "{path}");
        }
    }

    #[test]
    fn network_uses_remote_end_and_ignores_loopback() {
        let packet = |destination: [u8; 4], source: [u8; 4], destination_port: u16, source_port: u16| {
            let mut data = [42u32.to_le_bytes(), 1500u32.to_le_bytes(), destination, source].concat();
            data.extend(destination_port.to_be_bytes());
            data.extend(source_port.to_be_bytes());
            data
        };
        let mut s = state();
        let (local, remote) = ([192, 168, 0, 2], [8, 8, 8, 8]);
        send(&mut s, TCP_EVENTS, 10, 0, 0, &packet(remote, local, 443, 5000));
        send(&mut s, UDP_EVENTS, 11, 0, 0, &packet(local, remote, 5000, 443));
        send(&mut s, TCP_EVENTS, 10, 0, 0, &packet([127, 0, 0, 1], [127, 0, 0, 1], 80, 81));
        send(&mut s, TCP_EVENTS, 10, 0, 0, &packet(local, local, 80, 81));

        assert_eq!(s.net.len(), 1);
        let totals = &s.net[&(42, "8.8.8.8:443".parse().unwrap())];
        assert_eq!((totals.sent, totals.received), (1500, 1500));
    }

    #[test]
    fn reads_image_name_after_sid() {
        let mut data = vec![0u8; 36];
        data.extend(1u64.to_le_bytes()); // TOKEN_USER
        data.extend([0; 8]);
        data.extend([1, 5, 0, 0, 0, 0, 0, 5]); // SID com 5 subautoridades
        data.extend([0; 20]);
        data.extend(b"teste.exe\0");
        assert_eq!(process_image(Payload(&data), 4).as_deref(), Some("teste.exe"));

        let mut without_sid = vec![0u8; 40];
        without_sid.extend(b"a.exe\0");
        assert_eq!(process_image(Payload(&without_sid), 4).as_deref(), Some("a.exe"));
    }

    #[test]
    fn truncated_events_are_ignored() {
        let mut s = state();
        for provider in [PROCESS_EVENTS, THREAD_EVENTS, DISK_EVENTS, FILE_EVENTS, TCP_EVENTS, UDP_EVENTS] {
            for opcode in 0..=70 {
                send(&mut s, provider, opcode, 1, 0, &[1, 2, 3]);
            }
        }
        assert!(s.disk.is_empty() && s.net.is_empty() && s.file_names.is_empty());
    }

    #[test]
    fn converts_device_paths() {
        let s = state();
        assert_eq!(s.to_dos_path(r"\Device\HarddiskVolume1\x".into()), r"D:\x");
        assert_eq!(s.to_dos_path(r"\Device\Mup\servidor\x".into()), r"\\servidor\x");
        assert_eq!(s.to_dos_path(r"\Device\HarddiskVolume9\x".into()), r"\Device\HarddiskVolume9\x");
    }
}
