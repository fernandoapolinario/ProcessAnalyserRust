//! Informações que ajudam a reconhecer um processo: caminho, descrição e serviços hospedados.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, RwLock};

use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{HSTRING, PWSTR};

use super::wmi_query::{self, CIMV2, Item};
use crate::win::{LocalTime, OwnedHandle, from_wide};

/// Dados declarados pelo fabricante no próprio arquivo.
#[derive(Clone, Debug, Default)]
pub struct FileIdentity {
    pub description: String,
    pub company: String,
    pub product: String,
    pub version: String,
}

/// De onde o processo veio. Textos vazios quando o Windows não permite ler.
#[derive(Clone, Debug, Default)]
pub struct ProcessOrigin {
    pub command_line: String,
    pub opened_by: String,
    pub started: Option<LocalTime>,
}

#[derive(Clone, Debug)]
pub struct Service {
    pub name: String,
    pub description: String,
}

type ProcessKey = (i32, String);
type ServicesByPid = HashMap<i32, Vec<Service>>;

#[derive(Default)]
struct Origins {
    ready: HashMap<ProcessKey, ProcessOrigin>,
    loading: HashSet<ProcessKey>,
}

static IDENTITIES: LazyLock<Mutex<HashMap<String, FileIdentity>>> = LazyLock::new(Default::default);
static ORIGINS: LazyLock<Mutex<Origins>> = LazyLock::new(Default::default);
static STARTED_NAMES: LazyLock<Mutex<HashMap<i32, String>>> = LazyLock::new(Default::default);
static SERVICES: LazyLock<RwLock<Arc<ServicesByPid>>> = LazyLock::new(Default::default);

/// Guarda o nome de processos que podem encerrar antes da próxima coleta.
pub fn remember_name(pid: i32, image_name: &str) {
    STARTED_NAMES.lock().unwrap().insert(pid, file_stem(image_name));
}

pub fn remembered_name(pid: i32) -> Option<String> {
    STARTED_NAMES.lock().unwrap().get(&pid).cloned()
}

fn file_stem(path: &str) -> String {
    Path::new(path).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

pub fn path_of(pid: i32) -> Option<String> {
    unsafe {
        let handle = OwnedHandle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid as u32).ok()?);
        let mut buffer = vec![0u16; 32 << 10];
        let mut size = buffer.len() as u32;
        QueryFullProcessImageNameW(handle.0, PROCESS_NAME_WIN32, PWSTR(buffer.as_mut_ptr()), &mut size).ok()?;
        Some(String::from_utf16_lossy(&buffer[..size as usize]))
    }
}

pub fn identity_of(path: Option<&str>) -> FileIdentity {
    let Some(path) = path else { return FileIdentity::default() };
    if let Some(known) = IDENTITIES.lock().unwrap().get(path) {
        return known.clone();
    }
    let identity = read_identity(path).unwrap_or_default();
    IDENTITIES.lock().unwrap().insert(path.to_string(), identity.clone());
    identity
}

fn read_identity(path: &str) -> Option<FileIdentity> {
    let path = HSTRING::from(path);
    let size = unsafe { GetFileVersionInfoSizeW(&path, None) };
    if size == 0 {
        return None;
    }
    let mut block = vec![0u8; size as usize];
    unsafe { GetFileVersionInfoW(&path, None, size, block.as_mut_ptr().cast()) }.ok()?;

    // Idioma declarado pelo arquivo e, em seguida, os mais comuns (inglês em Unicode, ANSI e neutro).
    let mut languages: Vec<String> = query_version(&block, r"\VarFileInfo\Translation")
        .filter(|x| x.len() >= 2)
        .map(|x| format!("{:04X}{:04X}", x[0], x[1]))
        .into_iter()
        .collect();
    languages.extend(["040904B0", "040904E4", "04090000"].map(String::from));

    let mut fallback = None;
    for language in languages {
        let text = |name: &str| {
            query_version(&block, &format!(r"\StringFileInfo\{language}\{name}"))
                .map(|x| from_wide(x).trim().to_string())
                .unwrap_or_default()
        };
        let identity = FileIdentity {
            description: text("FileDescription"),
            company: text("CompanyName"),
            product: text("ProductName"),
            version: text("ProductVersion"),
        };
        if !identity.description.is_empty() {
            return Some(identity);
        }
        if fallback.is_none() && !(identity.company.is_empty() && identity.product.is_empty()) {
            fallback = Some(identity);
        }
    }
    fallback
}

/// Valor do bloco de versão, como palavras de 16 bits.
fn query_version<'a>(block: &'a [u8], name: &str) -> Option<&'a [u16]> {
    let (mut data, mut length) = (std::ptr::null_mut::<c_void>(), 0u32);
    let is_binary = name.starts_with(r"\VarFileInfo");
    unsafe {
        if !VerQueryValueW(block.as_ptr().cast(), &HSTRING::from(name), &mut data, &mut length).as_bool()
            || data.is_null()
            || length == 0
        {
            return None;
        }
        // O tamanho vem em bytes para dados binários e em caracteres para textos.
        let words = if is_binary { length as usize / 2 } else { length as usize };
        // Um arquivo malformado não pode nos fazer ler além do bloco.
        let offset = (data as usize).checked_sub(block.as_ptr() as usize)?;
        let available = block.len().checked_sub(offset)? / 2;
        if !(data as usize).is_multiple_of(2) {
            return None;
        }
        Some(std::slice::from_raw_parts(data.cast(), words.min(available)))
    }
}

/// Linha de comando e processo que o abriu. A consulta é lenta, então roda em segundo plano:
/// retorna nada na primeira vez e chama `loaded` quando terminar.
pub fn origin_of(pid: i32, name: &str, loaded: impl FnOnce() + Send + 'static) -> Option<ProcessOrigin> {
    let key = (pid, name.to_string());
    let mut origins = ORIGINS.lock().unwrap();
    if let Some(origin) = origins.ready.get(&key) {
        return Some(origin.clone());
    }
    if origins.loading.insert(key.clone()) {
        std::thread::spawn(move || {
            let origin = read_origin(pid).unwrap_or_default();
            let mut origins = ORIGINS.lock().unwrap();
            origins.loading.remove(&key);
            origins.ready.insert(key, origin);
            drop(origins);
            loaded();
        });
    }
    None
}

fn read_origin(pid: i32) -> Option<ProcessOrigin> {
    let find = |id: i64| -> Option<Item> {
        let query = format!(
            "SELECT Name, CommandLine, ParentProcessId, CreationDate FROM Win32_Process WHERE ProcessId = {id}"
        );
        wmi_query::query(CIMV2, &query).ok()?.into_iter().next()
    };
    let process = find(pid.into())?;
    let started = process.text("CreationDate");
    let opened_by = match process.integer("ParentProcessId") {
        Some(parent_pid) if parent_pid > 0 => find(parent_pid)
            // O PID do pai pode ter sido reutilizado por um processo mais novo; nesse caso, não é o pai.
            // O formato do WMI (aaaammddhhmmss.ffffff) pode ser comparado como texto.
            .filter(|parent| {
                let parent_started = parent.text("CreationDate");
                started.is_empty() || parent_started <= started
            })
            .map(|parent| format!("{} (PID {parent_pid})", file_stem(&parent.text("Name"))))
            .unwrap_or_else(|| "um processo que já foi encerrado".to_string()),
        _ => String::new(),
    };
    Some(ProcessOrigin { command_line: process.text("CommandLine"), opened_by, started: parse_wmi_date(&started) })
}

/// Formato do WMI: 20260131235959.123456-180, já em hora local.
fn parse_wmi_date(text: &str) -> Option<LocalTime> {
    let part = |start: usize, end: usize| text.get(start..end)?.parse::<u16>().ok();
    Some(LocalTime {
        year: part(0, 4)?,
        month: part(4, 6)?,
        day: part(6, 8)?,
        hour: part(8, 10)?,
        minute: part(10, 12)?,
        second: part(12, 14)?,
    })
}

/// Serviços do Windows hospedados pelo processo; essencial para distinguir os vários svchost.
pub fn services_of(pid: i32) -> Vec<Service> {
    SERVICES.read().unwrap().get(&pid).cloned().unwrap_or_default()
}

pub fn service_names(pid: i32) -> String {
    let services = SERVICES.read().unwrap().clone();
    services.get(&pid).map_or(String::new(), |list| list.iter().map(|s| s.name.as_str()).collect::<Vec<_>>().join(", "))
}

pub fn refresh_services() {
    let query = "SELECT ProcessId, DisplayName, Description FROM Win32_Service WHERE ProcessId > 0";
    // Em caso de falha, mantém a lista anterior.
    let Ok(items) = wmi_query::query(CIMV2, query) else { return };
    let mut services = ServicesByPid::new();
    for item in items {
        let Some(pid) = item.integer("ProcessId") else { continue };
        services
            .entry(pid as i32)
            .or_default()
            .push(Service { name: item.text("DisplayName"), description: item.text("Description") });
    }
    *SERVICES.write().unwrap() = Arc::new(services);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wmi_date() {
        let date = parse_wmi_date("20260131235958.123456-180").unwrap();
        assert_eq!(date.date_time(), "31/01/2026 23:59:58");
        assert_eq!(parse_wmi_date(""), None);
    }

    #[test]
    fn reads_identity_of_windows_file() {
        let path = crate::win::windows_directory().join("explorer.exe");
        let identity = identity_of(path.to_str());
        assert!(identity.company.contains("Microsoft"), "{identity:?}");
        assert!(!identity.description.is_empty() && !identity.version.is_empty());
    }

    #[test]
    fn reads_own_path_and_origin() {
        let pid = std::process::id() as i32;
        assert_eq!(
            path_of(pid).unwrap().to_lowercase(),
            std::env::current_exe().unwrap().to_str().unwrap().to_lowercase()
        );
        let origin = read_origin(pid).unwrap();
        assert!(!origin.command_line.is_empty() && origin.started.is_some(), "{origin:?}");
    }
}
