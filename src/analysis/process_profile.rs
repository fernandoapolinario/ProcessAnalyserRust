//! Monta a ficha "O que é este processo".

use super::process_knowledge;
use crate::collector::models::ProcStat;
use crate::collector::process_details;
use crate::text::{percent1, size};
use crate::win;

#[derive(Clone, Debug, PartialEq)]
pub struct ProfileRow {
    pub label: &'static str,
    pub text: String,
    pub is_warning: bool,
}

/// * `pid`: nulo quando a seleção é um grupo.
/// * `members`: processos da seleção ainda em execução, do maior para o menor.
/// * `loaded`: chamado quando os dados lentos ficarem prontos.
pub fn build(
    name: &str,
    pid: Option<i32>,
    members: &[&ProcStat],
    loaded: impl FnOnce() + Send + 'static,
) -> Vec<ProfileRow> {
    let mut rows = Vec::new();
    let mut add = |label: &'static str, text: &str| {
        if !text.trim().is_empty() {
            rows.push(ProfileRow { label, text: text.to_string(), is_warning: label == "Atenção" });
        }
    };

    let mut paths: Vec<String> = Vec::new();
    for path in members.iter().filter_map(|m| process_details::path_of(m.pid)) {
        if !paths.iter().any(|p| p.to_lowercase() == path.to_lowercase()) {
            paths.push(path);
        }
    }
    let identity = process_details::identity_of(paths.first().map(String::as_str));
    let known = process_knowledge::find(name);

    for path in paths.iter().filter(|p| process_knowledge::is_out_of_place(name, p)) {
        add(
            "Atenção",
            &format!(
                "Este nome é de um componente do Windows, mas o programa está em {path}. \
                 Pode ser um programa malicioso disfarçado: verifique o arquivo com o antivírus."
            ),
        );
    }

    match known {
        Some(known) => {
            add("O que é", known.what);
            add("Se o uso estiver alto", known.high_usage);
            add("Posso finalizar?", known.ending);
        }
        None if !identity.description.is_empty() => {
            add("O que é", &format!("{} (descrição do fabricante).", identity.description));
        }
        None => {
            add("O que é", "Sem descrição conhecida. Confira o local do programa e quem o abriu, ou pesquise na web.")
        }
    }

    if let Some(pid) = pid {
        let services: Vec<String> = process_details::services_of(pid)
            .into_iter()
            .map(|s| {
                if s.description.is_empty() {
                    format!("• {}", s.name)
                } else {
                    format!("• {}: {}", s.name, s.description)
                }
            })
            .collect();
        add("Serviços", &services.join("\n"));
    }

    let maker = [identity.company, identity.product, identity.version];
    add("Fabricante", &maker.into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · "));
    if !paths.is_empty() {
        add("Local", &paths.join("\n"));
    } else if !members.is_empty() {
        add("Local", if win::is_elevated() { "Não informado pelo Windows" } else { "Requer administrador" });
    }

    if let (Some(pid), false) = (pid, members.is_empty()) {
        match process_details::origin_of(pid, name, loaded) {
            Some(origin) => {
                add("Aberto por", &origin.opened_by);
                add("Iniciado em", &origin.started.map(|t| t.date_time()).unwrap_or_default());
                add("Linha de comando", &origin.command_line);
            }
            None => add("Aberto por", "Consultando…"),
        }
    }

    if members.is_empty() {
        add("Uso agora", "Este processo já foi encerrado.");
    } else {
        let bytes = |value: fn(&ProcStat) -> i64| size(members.iter().map(|p| value(p)).sum::<i64>() as f64);
        let percent = |value: fn(&ProcStat) -> f64| percent1(members.iter().map(|p| value(p)).sum::<f64>().min(100.0));
        let count = if members.len() > 1 { format!("{} processos somados. ", members.len()) } else { String::new() };
        add(
            "Uso agora",
            &format!(
                "{count}CPU {} · RAM {} · Memória privada {} · GPU {} · Memória de vídeo {}",
                percent(|p| p.cpu_percent),
                bytes(|p| p.working_set),
                bytes(|p| p.private_bytes),
                percent(|p| p.gpu_percent),
                bytes(|p| p.gpu_memory),
            ),
        );
    }
    rows
}
