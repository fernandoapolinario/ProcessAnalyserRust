use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

const SYSTEM_PROCESS_INFORMATION: i32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: i32, buffer: *mut c_void, length: u32, needed: *mut u32) -> u32;
}

pub struct ProcessEntry {
    pub pid: i32,
    pub name: String,
    pub create_time: i64,
    /// Tempo de CPU (kernel + usuário), em unidades de 100 ns.
    pub cpu_time: i64,
    pub private_working_set: i64,
    pub private_bytes: i64,
    pub threads: Vec<u32>,
}

/// Lista todos os processos em uma única consulta ao kernel. Não abre cada processo, então inclui
/// os protegidos e os de outros usuários mesmo sem administrador.
pub fn read() -> Result<Vec<ProcessEntry>, String> {
    static BUFFER_SIZE: AtomicUsize = AtomicUsize::new(1 << 20);
    loop {
        let size = BUFFER_SIZE.load(Ordering::Relaxed);
        let mut buffer = vec![0u64; size / 8];
        let mut needed = 0;
        // SAFETY: o tamanho informado é o do buffer.
        let status = unsafe {
            NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION, buffer.as_mut_ptr().cast(), size as u32, &mut needed)
        };
        match status {
            // SAFETY: o kernel preencheu o buffer com registros válidos.
            0 => return Ok(unsafe { parse(buffer.as_ptr().cast()) }),
            // Folga, pois processos podem surgir entre as duas chamadas.
            STATUS_INFO_LENGTH_MISMATCH => {
                let next = (size * 2).max(needed as usize + (64 << 10)).next_multiple_of(8);
                BUFFER_SIZE.store(next, Ordering::Relaxed);
            }
            _ => return Err(format!("NtQuerySystemInformation falhou: 0x{status:08X}")),
        }
    }
}

/// Deslocamentos de SYSTEM_PROCESS_INFORMATION em x64 (o projeto compila só para 64 bits).
unsafe fn parse(mut entry: *const u8) -> Vec<ProcessEntry> {
    const THREADS_OFFSET: usize = 256;
    const THREAD_SIZE: usize = 80;
    const THREAD_ID_OFFSET: usize = 48;

    let mut result = Vec::with_capacity(512);
    unsafe {
        let read_i64 = |p: *const u8, offset: usize| p.add(offset).cast::<i64>().read_unaligned();
        let read_u32 = |p: *const u8, offset: usize| p.add(offset).cast::<u32>().read_unaligned();
        loop {
            let pid = read_i64(entry, 80) as i32;
            // 0 é o tempo ocioso
            if pid != 0 {
                let name_length = entry.add(56).cast::<u16>().read_unaligned() as usize / 2;
                let name_pointer = entry.add(64).cast::<*const u16>().read_unaligned();
                let mut name = if name_pointer.is_null() {
                    format!("PID {pid}")
                } else {
                    String::from_utf16_lossy(std::slice::from_raw_parts(name_pointer, name_length))
                };
                strip_exe(&mut name);
                let threads = entry.add(THREADS_OFFSET);
                result.push(ProcessEntry {
                    pid,
                    name,
                    create_time: read_i64(entry, 32),
                    cpu_time: read_i64(entry, 40) + read_i64(entry, 48),
                    private_working_set: read_i64(entry, 8),
                    private_bytes: read_i64(entry, 200),
                    threads: (0..read_u32(entry, 4) as usize)
                        .map(|i| read_i64(threads, i * THREAD_SIZE + THREAD_ID_OFFSET) as u32)
                        .collect(),
                });
            }
            match read_u32(entry, 0) {
                0 => return result,
                next => entry = entry.add(next as usize),
            }
        }
    }
}

fn strip_exe(name: &mut String) {
    let bytes = name.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        name.truncate(bytes.len() - 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_this_process_and_thread() {
        let thread = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
        let list = read().unwrap();
        let me = list.iter().find(|p| p.pid == std::process::id() as i32).expect("processo atual ausente");
        assert!(me.threads.contains(&thread));
        assert!(me.private_bytes > 0 && me.private_working_set > 0);
        assert!(list.iter().any(|p| p.pid == 4 && p.name == "System"));
    }

    #[test]
    fn strips_extension_in_any_case() {
        for (input, expected) in [("a.EXE", "a"), ("vmmem", "vmmem"), ("çé.exe", "çé"), ("exe", "exe")] {
            let mut name = input.to_string();
            strip_exe(&mut name);
            assert_eq!(name, expected);
        }
    }
}
