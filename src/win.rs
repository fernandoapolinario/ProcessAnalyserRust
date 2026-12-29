//! Pequenos utilitários sobre a API do Windows, usados por todo o app.

use std::path::PathBuf;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::SystemInformation::{GetLocalTime, GetWindowsDirectoryW};
use windows::Win32::System::Threading::{ALL_PROCESSOR_GROUPS, GetActiveProcessorCount};
use windows::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR};

/// Handle fechado automaticamente.
pub struct OwnedHandle(pub HANDLE);

// SAFETY: um handle do kernel pode ser usado e fechado por qualquer thread do processo.
unsafe impl Send for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: o handle pertence a este objeto e só é fechado aqui.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Data e hora locais.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalTime {
    pub year: u16,
    pub month: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
}

impl LocalTime {
    pub fn now() -> Self {
        let t = unsafe { GetLocalTime() };
        Self { year: t.wYear, month: t.wMonth, day: t.wDay, hour: t.wHour, minute: t.wMinute, second: t.wSecond }
    }

    pub fn time(&self) -> String {
        format!("{:02}:{:02}:{:02}", self.hour, self.minute, self.second)
    }

    pub fn date_time(&self) -> String {
        format!("{:02}/{:02}/{:04} {}", self.day, self.month, self.year, self.time())
    }
}

/// Texto UTF-16 até o primeiro caractere nulo.
pub fn from_wide(text: &[u16]) -> String {
    let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin() }.as_bool()
}

pub fn processor_count() -> u32 {
    unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) }.max(1)
}

pub fn windows_directory() -> PathBuf {
    let mut buffer = [0u16; 260];
    unsafe { GetWindowsDirectoryW(Some(&mut buffer)) };
    from_wide(&buffer).into()
}

/// Abre um programa ou endereço pelo shell. Retorna falso se o Windows ou o usuário recusar.
pub fn shell_execute(verb: &str, target: &str) -> bool {
    let (verb, target) = (HSTRING::from(verb), HSTRING::from(target));
    let result = unsafe { ShellExecuteW(None, &verb, &target, PCWSTR::null(), PCWSTR::null(), SW_SHOWNORMAL) };
    result.0 as usize > 32
}
