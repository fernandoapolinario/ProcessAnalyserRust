//! Relatório em texto para anexar a um chamado.

use std::fmt::Write;
use std::sync::Arc;

use super::analyzer::{self, Sort};
use crate::collector::hardware;
use crate::collector::kernel_trace::KernelTrace;
use crate::collector::models::{Resource, Snapshot};
use crate::text::{fixed0, percent1};

pub fn build(window: &[Arc<Snapshot>], trace: &KernelTrace) -> String {
    let Some(last) = window.last() else { return "Nenhum dado coletado.".to_string() };
    let tracing = trace.is_running();

    let mut text = String::new();
    let mut line = |content: &str| {
        let _ = writeln!(text, "{content}");
    };
    let seconds: f64 = window.iter().map(|s| s.seconds).sum();
    line(&format!("ProcessAnalyser - {} (média de {} s)", last.time.date_time(), fixed0(seconds)));
    if !tracing {
        let error = trace.error().unwrap_or_default();
        line(&format!("Rastreamento de arquivos e rede indisponível: {error}"));
    }

    for resource in resources(last) {
        let diagnosis = analyzer::diagnose(resource, window, tracing);
        line("");
        line(&format!("== {} ==", diagnosis.title));
        for paragraph in [hardware::get(resource, last).details, diagnosis.text] {
            if !paragraph.is_empty() {
                line(&paragraph);
            }
        }

        let headers = analyzer::headers(resource);
        for group in analyzer::rank(resource, window, 8, Sort::default()) {
            // Nos grupos, lista também os três processos mais pesados, para o chamado ter os PIDs.
            for row in std::iter::once(&group.header).chain(group.children.iter().take(3)) {
                let indent = if row.is_child { "    " } else { "" };
                let detail = if row.detail.is_empty() { String::new() } else { format!(" | {}", row.detail) };
                line(&format!(
                    "  {indent}{:>7}  {} | {}: {} | {}: {}{detail}",
                    percent1(row.impact),
                    row.label(),
                    headers.a,
                    row.a,
                    headers.b,
                    row.b
                ));
            }
        }

        let items = analyzer::items(resource, window, None, 8);
        if !items.is_empty() {
            line(if matches!(resource, Resource::Disk(_)) { "  Arquivos:" } else { "  Destinos:" });
        }
        for item in items {
            let content = format!("  {:>7}  {} [{}] {}", percent1(item.impact), item.item, item.process, item.note);
            line(content.trim_end());
        }
    }
    text.replace('\n', "\r\n")
}

pub fn resources(snapshot: &Snapshot) -> Vec<Resource> {
    let mut result = vec![Resource::Cpu, Resource::Memory];
    result.extend(snapshot.disks.iter().map(|d| Resource::Disk(d.number)));
    if snapshot.has_gpu {
        result.push(Resource::Gpu);
    }
    result.push(Resource::Network);
    result
}
