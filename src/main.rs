#![cfg_attr(not(test), windows_subsystem = "windows")]

#[cfg(not(all(windows, target_pointer_width = "64")))]
compile_error!("O ProcessAnalyser só funciona no Windows de 64 bits.");

mod analysis;
mod collector;
mod text;
mod ui;
mod win;

use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::WAIT_TIMEOUT;
use windows::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
use windows::Win32::UI::WindowsAndMessaging::{MB_OK, MessageBoxW};
use windows::core::HSTRING;

use analysis::report;
use collector::process_details;
use collector::sampler::Sampler;

fn main() -> ExitCode {
    let _instance = match claim_single_instance() {
        Ok(instance) => instance,
        Err(message) => return fail(message),
    };

    // Uso sem janela: ProcessAnalyser.exe --relatorio saida.txt [segundos]
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() >= 2 && args[0] == "--relatorio" {
        let seconds = args.get(2).and_then(|s| s.to_str()?.parse::<i64>().ok()).map_or(10, |s| s.clamp(1, 60));
        return match write_report(Path::new(&args[1]), seconds as usize) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        };
    }

    match ui::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => fail(&format!("Não foi possível abrir a janela: {error}")),
    }
}

fn fail(message: &str) -> ExitCode {
    unsafe { MessageBoxW(None, &HSTRING::from(message), &HSTRING::from("ProcessAnalyser"), MB_OK) };
    ExitCode::FAILURE
}

/// Duas instâncias elevadas disputariam a mesma sessão ETW. Sem elevação não há sessão a proteger.
fn claim_single_instance() -> Result<Option<win::OwnedHandle>, &'static str> {
    if !win::is_elevated() {
        return Ok(None);
    }
    let name = HSTRING::from(r"Local\ProcessAnalyserRust");
    let Ok(mutex) = (unsafe { CreateMutexW(None, false, &name) }) else { return Ok(None) };
    let mutex = win::OwnedHandle(mutex);
    // A espera cobre o reinício como administrador. Se a instância anterior foi encerrada
    // à força, o Windows avisa que o mutex foi abandonado, e ele passa a ser nosso.
    if unsafe { WaitForSingleObject(mutex.0, 5000) } == WAIT_TIMEOUT {
        return Err("O ProcessAnalyser já está aberto.");
    }
    Ok(Some(mutex))
}

fn write_report(path: &Path, seconds: usize) -> std::io::Result<()> {
    process_details::refresh_services();
    let (sender, receiver) = mpsc::channel();
    let sampler = Sampler::start(move |snapshot| {
        let _ = sender.send(Arc::new(snapshot));
    });
    let deadline = Instant::now() + Duration::from_secs(seconds as u64 * 3 + 15);
    let mut window = Vec::new();
    while window.len() < seconds {
        match receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(snapshot) => window.push(snapshot),
            Err(_) => break,
        }
    }
    std::fs::write(path, report::build(&window, sampler.trace()))
}
