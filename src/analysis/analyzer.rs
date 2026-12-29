use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Arc;

use super::file_hints;
use super::process_knowledge::ENDED_SUFFIX;
use crate::collector::models::{DiskIo, NetIo, ProcStat, Resource, Snapshot};
use crate::collector::{hardware, process_details};
use crate::text::{fixed0, fixed1, percent1, rate, size};
use crate::win;

type Window<'a> = &'a [Arc<Snapshot>];

/// Um processo no ranking. O significado de `a` e `b` depende do recurso (ver `headers`).
#[derive(Clone, Debug, PartialEq)]
pub struct ProcessRow {
    pub pid: i32,
    pub name: String,
    pub impact: f64,
    pub a: String,
    pub b: String,
    pub detail: String,
    /// Quantidade de processos somados nesta linha.
    pub count: usize,
    pub is_child: bool,
}

impl ProcessRow {
    pub fn is_group(&self) -> bool {
        self.count > 1
    }

    pub fn name_text(&self) -> String {
        if self.is_group() { format!("{} ({})", self.name, self.count) } else { self.name.clone() }
    }

    pub fn label(&self) -> String {
        if self.is_group() {
            format!("{} ({} processos)", self.name, self.count)
        } else {
            format!("{} (PID {})", self.name, self.pid)
        }
    }

    pub fn selection(&self) -> Selection {
        Selection { pid: (!self.is_group()).then_some(self.pid), name: self.name.clone() }
    }
}

/// Processos do mesmo programa. `children` fica vazio quando há um só.
#[derive(Debug)]
pub struct ProcessGroup {
    pub header: ProcessRow,
    pub children: Vec<ProcessRow>,
}

/// Um processo ou, sem PID, todos os processos do programa.
#[derive(Clone, Debug, PartialEq)]
pub struct Selection {
    pub pid: Option<i32>,
    pub name: String,
}

/// Um arquivo ou endereço remoto.
#[derive(Clone, Debug)]
pub struct ItemRow {
    pub item: String,
    pub process: String,
    pub impact: f64,
    pub a: String,
    pub b: String,
    pub note: String,
}

/// Coluna usada na ordenação, na mesma ordem das colunas da tabela.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Name,
    Pid,
    Impact,
    A,
    B,
    Detail,
}

impl SortKey {
    pub const COLUMNS: [Self; 6] = [Self::Name, Self::Pid, Self::Impact, Self::A, Self::B, Self::Detail];

    /// Consumo começa do maior para o menor; nome e PID, em ordem crescente.
    pub fn descends_by_default(self) -> bool {
        !matches!(self, Self::Name | Self::Pid)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sort {
    pub key: SortKey,
    pub descending: bool,
}

/// Mais onerosos primeiro.
impl Default for Sort {
    fn default() -> Self {
        Self { key: SortKey::Impact, descending: true }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Ok,
    Warning,
    Critical,
}

#[derive(Clone, Debug)]
pub struct Diagnosis {
    pub severity: Severity,
    pub title: String,
    pub text: String,
}

#[derive(Clone, Copy)]
pub struct Headers {
    pub impact: &'static str,
    pub a: &'static str,
    pub b: &'static str,
    pub detail: &'static str,
}

impl Headers {
    pub fn of(&self, key: SortKey) -> &'static str {
        match key {
            SortKey::Name => "Processo",
            SortKey::Pid => "PID",
            SortKey::Impact => self.impact,
            SortKey::A => self.a,
            SortKey::B => self.b,
            SortKey::Detail => self.detail,
        }
    }
}

pub fn headers(resource: Resource) -> Headers {
    let (impact, a, b, detail) = match resource {
        Resource::Cpu => ("CPU total", "Núcleos usados", "Memória", "Serviços hospedados"),
        Resource::Memory => ("RAM total", "Em RAM", "Memória privada", "Variação no período"),
        Resource::Disk(_) => ("Tempo de disco", "Leitura", "Gravação", "Arquivo mais acessado"),
        Resource::Gpu => ("GPU", "Memória de vídeo", "Mecanismo", "Serviços hospedados"),
        Resource::Network => ("Do tráfego", "Recebido", "Enviado", "Principal destino"),
    };
    Headers { impact, a, b, detail }
}

/// Ordenações que fazem sentido para o recurso; a primeira é a padrão (mais onerosos).
pub fn sort_keys(resource: Resource) -> &'static [SortKey] {
    use SortKey::*;
    match resource {
        Resource::Memory => &[Impact, B, Detail, Name, Pid],
        Resource::Gpu => &[Impact, A, Name, Pid],
        Resource::Cpu => &[Impact, B, Name, Pid],
        Resource::Disk(_) | Resource::Network => &[Impact, A, B, Name, Pid],
    }
}

/// Valores numéricos de um processo; os textos só são montados para as linhas exibidas.
#[derive(Clone, Default)]
struct Candidate {
    pid: i32,
    name: String,
    impact: f64,
    a: f64,
    b: f64,
    growth: f64,
    engine: String,
}

/// Texto da coluna de detalhe para um conjunto de processos (um processo ou o grupo inteiro).
type DetailFn<'a> = Box<dyn Fn(&[&Candidate]) -> String + 'a>;

/// Agrupa mantendo a ordem em que as chaves aparecem.
fn group_by<K: Eq + Hash + Clone, V>(items: impl IntoIterator<Item = V>, key: impl Fn(&V) -> K) -> Vec<(K, Vec<V>)> {
    let mut index: HashMap<K, usize> = HashMap::new();
    let mut groups: Vec<(K, Vec<V>)> = Vec::new();
    for item in items {
        let k = key(&item);
        let position = *index.entry(k.clone()).or_insert_with(|| {
            groups.push((k, Vec::new()));
            groups.len() - 1
        });
        groups[position].1.push(item);
    }
    groups
}

/// Chave com a maior soma. Em caso de empate, vale a menor chave, para o texto não oscilar.
fn heaviest<K: Eq + Hash + Ord>(items: impl IntoIterator<Item = (K, f64)>) -> Option<K> {
    let mut totals: HashMap<K, f64> = HashMap::new();
    for (key, value) in items {
        *totals.entry(key).or_default() += value;
    }
    totals.into_iter().max_by(|x, y| x.1.total_cmp(&y.1).then_with(|| y.0.cmp(&x.0))).map(|x| x.0)
}

/// Processos agrupados pelo nome do programa, já ordenados (grupos e processos de cada grupo).
pub fn rank(resource: Resource, window: Window, limit: usize, sort: Sort) -> Vec<ProcessGroup> {
    let (candidates, detail) = candidates(resource, window);
    let mut groups: Vec<(Candidate, Vec<Candidate>)> = group_by(candidates, |c| c.name.clone())
        .into_iter()
        .map(|(_, members)| (total_of(&members), members))
        .collect();
    groups.sort_by(|x, y| compare(&x.0, &y.0, sort));
    groups.truncate(limit);

    groups
        .into_iter()
        .map(|(total, mut members)| {
            let all: Vec<&Candidate> = members.iter().collect();
            let mut header = to_row(resource, &total, detail(&all));
            header.count = members.len();
            let mut children = Vec::new();
            if members.len() > 1 {
                members.sort_by(|x, y| compare(x, y, sort));
                children
                    .extend(members.iter().map(|c| ProcessRow { is_child: true, ..to_row(resource, c, detail(&[c])) }));
            }
            ProcessGroup { header, children }
        })
        .collect()
}

fn total_of(members: &[Candidate]) -> Candidate {
    let sum = |value: fn(&Candidate) -> f64| members.iter().map(value).sum::<f64>();
    let Some(top) = members.iter().reduce(|x, y| if y.impact > x.impact { y } else { x }) else {
        return Candidate::default();
    };
    Candidate {
        pid: members.iter().map(|c| c.pid).min().unwrap_or(top.pid),
        name: top.name.clone(),
        impact: sum(|c| c.impact).min(100.0),
        a: sum(|c| c.a),
        b: sum(|c| c.b),
        growth: sum(|c| c.growth),
        engine: top.engine.clone(),
    }
}

fn compare(x: &Candidate, y: &Candidate, sort: Sort) -> Ordering {
    let ascending = match sort.key {
        SortKey::Name => x.name.to_lowercase().cmp(&y.name.to_lowercase()),
        SortKey::Pid => x.pid.cmp(&y.pid),
        SortKey::A => x.a.total_cmp(&y.a),
        SortKey::B => x.b.total_cmp(&y.b),
        SortKey::Detail => x.growth.total_cmp(&y.growth),
        SortKey::Impact => x.impact.total_cmp(&y.impact),
    };
    let primary = if sort.descending { ascending.reverse() } else { ascending };
    primary.then_with(|| y.impact.total_cmp(&x.impact)).then_with(|| y.a.total_cmp(&x.a))
}

fn to_row(resource: Resource, c: &Candidate, detail: String) -> ProcessRow {
    let (a, b) = match resource {
        Resource::Cpu => {
            let processors = win::processor_count();
            (format!("{} de {processors}", fixed1(c.impact * f64::from(processors) / 100.0)), size(c.b))
        }
        Resource::Memory => (size(c.a), size(c.b)),
        Resource::Gpu => (size(c.a), c.engine.clone()),
        Resource::Disk(_) | Resource::Network => (rate(c.a), rate(c.b)),
    };
    ProcessRow { pid: c.pid, name: c.name.clone(), impact: c.impact, a, b, detail, count: 1, is_child: false }
}

fn candidates<'a>(resource: Resource, window: Window<'a>) -> (Vec<Candidate>, DetailFn<'a>) {
    let Some(last) = window.last() else { return (Vec::new(), Box::new(|_| String::new())) };
    let seconds = seconds_of(window);

    // Em um grupo, a lista de serviços de todos os processos seria longa demais: aparece ao expandir.
    let services = |members: &[&Candidate]| match members {
        [single] => process_details::service_names(single.pid),
        _ => String::new(),
    };

    match resource {
        Resource::Disk(number) => {
            let by_pid = group_by(disk_io_of(number, window), |x| x.pid);
            let total: f64 = by_pid.iter().flat_map(|g| &g.1).map(|x| x.service_ms).sum();
            let list = by_pid
                .iter()
                .map(|(pid, io)| Candidate {
                    pid: *pid,
                    name: name_of(*pid, window),
                    impact: share(io.iter().map(|x| x.service_ms).sum(), total),
                    a: io.iter().map(|x| x.read_bytes as f64).sum::<f64>() / seconds,
                    b: io.iter().map(|x| x.write_bytes as f64).sum::<f64>() / seconds,
                    ..Default::default()
                })
                .collect();
            let by_pid: HashMap<i32, Vec<&DiskIo>> = by_pid.into_iter().collect();
            let detail = move |members: &[&Candidate]| {
                let io = members.iter().filter_map(|c| by_pid.get(&c.pid)).flatten();
                heaviest(io.map(|x| (&*x.file, x.service_ms))).unwrap_or_default().to_string()
            };
            (list, Box::new(detail))
        }
        Resource::Network => {
            let by_pid = group_by(net_io_of(window), |x| x.pid);
            let total: f64 = by_pid.iter().flat_map(|g| &g.1).map(|x| traffic(x)).sum();
            let list = by_pid
                .iter()
                .map(|(pid, io)| Candidate {
                    pid: *pid,
                    name: name_of(*pid, window),
                    impact: share(io.iter().map(|x| traffic(x)).sum(), total),
                    a: io.iter().map(|x| x.received as f64).sum::<f64>() / seconds,
                    b: io.iter().map(|x| x.sent as f64).sum::<f64>() / seconds,
                    ..Default::default()
                })
                .collect();
            let by_pid: HashMap<i32, Vec<&NetIo>> = by_pid.into_iter().collect();
            let detail = move |members: &[&Candidate]| {
                let io = members.iter().filter_map(|c| by_pid.get(&c.pid)).flatten();
                heaviest(io.map(|x| (x.remote.as_str(), traffic(x)))).unwrap_or_default().to_string()
            };
            (list, Box::new(detail))
        }
        Resource::Memory => {
            let list = last
                .processes
                .values()
                .map(|p| Candidate {
                    pid: p.pid,
                    name: p.name.clone(),
                    impact: share(p.working_set as f64, last.memory_total as f64),
                    a: p.working_set as f64,
                    b: p.private_bytes as f64,
                    growth: growth(p, window),
                    ..Default::default()
                })
                .collect();
            let detail = |members: &[&Candidate]| {
                let growth: f64 = members.iter().map(|c| c.growth).sum();
                if growth.abs() < f64::from(1 << 20) {
                    "estável".to_string()
                } else {
                    format!("{}{}", if growth > 0.0 { "+" } else { "−" }, size(growth.abs()))
                }
            };
            (list, Box::new(detail))
        }
        Resource::Gpu => {
            let list = last
                .processes
                .values()
                .map(|p| Candidate {
                    pid: p.pid,
                    name: p.name.clone(),
                    impact: average(p.pid, window, |x| x.gpu_percent),
                    a: p.gpu_memory as f64,
                    engine: p.gpu_engine.clone(),
                    ..Default::default()
                })
                .filter(|c| c.impact >= 0.05 || c.a > 0.0)
                .collect();
            (list, Box::new(services))
        }
        Resource::Cpu => {
            let list = last
                .processes
                .values()
                .map(|p| {
                    let percent = average(p.pid, window, |x| x.cpu_percent);
                    Candidate {
                        pid: p.pid,
                        name: p.name.clone(),
                        impact: percent,
                        a: percent,
                        b: p.working_set as f64,
                        ..Default::default()
                    }
                })
                .collect();
            (list, Box::new(services))
        }
    }
}

/// Arquivos (disco) ou endereços (rede), da seleção ou de todos os processos.
pub fn items(resource: Resource, window: Window, selection: Option<&Selection>, limit: usize) -> Vec<ItemRow> {
    let seconds = seconds_of(window);
    // Sem PID, o nome seleciona todos os processos do programa.
    let selected = |pids: HashSet<i32>| -> HashSet<i32> {
        match selection {
            None => pids,
            Some(Selection { pid: Some(pid), .. }) => HashSet::from([*pid]),
            Some(Selection { name, .. }) => pids.into_iter().filter(|&p| name_of(p, window) == *name).collect(),
        }
    };

    let mut rows: Vec<ItemRow> = match resource {
        Resource::Disk(number) => {
            let io = disk_io_of(number, window);
            let total: f64 = io.iter().map(|x| x.service_ms).sum();
            let pids = selected(io.iter().map(|x| x.pid).collect());
            group_by(io.into_iter().filter(|x| pids.contains(&x.pid)), |x| (x.pid, x.file.clone()))
                .into_iter()
                .map(|((pid, file), io)| {
                    let hint = file_hints::explain(&file);
                    let cache = if io.iter().any(|x| x.via_cache) {
                        "Gravado pelo cache do Windows em nome deste processo."
                    } else {
                        ""
                    };
                    ItemRow {
                        item: file.to_string(),
                        process: name_of(pid, window),
                        impact: share(io.iter().map(|x| x.service_ms).sum(), total),
                        a: rate(io.iter().map(|x| x.read_bytes as f64).sum::<f64>() / seconds),
                        b: rate(io.iter().map(|x| x.write_bytes as f64).sum::<f64>() / seconds),
                        note: format!("{hint} {cache}").trim().to_string(),
                    }
                })
                .collect()
        }
        Resource::Network => {
            let io = net_io_of(window);
            let total: f64 = io.iter().map(|x| traffic(x)).sum();
            let pids = selected(io.iter().map(|x| x.pid).collect());
            group_by(io.into_iter().filter(|x| pids.contains(&x.pid)), |x| (x.pid, x.remote.clone()))
                .into_iter()
                .map(|((pid, remote), io)| ItemRow {
                    item: remote,
                    process: name_of(pid, window),
                    impact: share(io.iter().map(|x| traffic(x)).sum(), total),
                    a: rate(io.iter().map(|x| x.received as f64).sum::<f64>() / seconds),
                    b: rate(io.iter().map(|x| x.sent as f64).sum::<f64>() / seconds),
                    note: String::new(),
                })
                .collect()
        }
        _ => Vec::new(),
    };
    rows.sort_by(|x, y| y.impact.total_cmp(&x.impact).then_with(|| x.item.cmp(&y.item)));
    rows.truncate(limit);
    rows
}

pub fn diagnose(resource: Resource, window: Window, tracing: bool) -> Diagnosis {
    let Some(last) = window.last() else {
        return Diagnosis { severity: Severity::Ok, title: "Coletando dados…".to_string(), text: String::new() };
    };
    let mut result = diagnose_usage(resource, window, last, tracing);
    let hardware = hardware::get(resource, last);
    if hardware.celsius.is_some_and(|c| c >= hardware.temperature_limit) {
        if result.severity == Severity::Ok {
            result.severity = Severity::Warning;
        }
        result.text = format!(
            "{}\nTemperatura alta: {}. O componente pode reduzir a velocidade para se proteger; confira a ventilação.",
            result.text,
            hardware.temperature_text()
        );
    }
    if !hardware.health_problem.is_empty() {
        result.severity = Severity::Critical;
        result.text = format!("{}\n{}", hardware.health_problem, result.text);
    }
    result.text = result.text.trim().to_string();
    result
}

fn diagnose_usage(resource: Resource, window: Window, last: &Snapshot, tracing: bool) -> Diagnosis {
    let percent = mean(window.iter().map(|s| s.percent_of(resource)));
    let (warning, critical) = if resource == Resource::Memory { (80.0, 92.0) } else { (60.0, 85.0) };
    let mut severity = if percent >= critical {
        Severity::Critical
    } else if percent >= warning {
        Severity::Warning
    } else {
        Severity::Ok
    };
    let top = rank(resource, window, 1, Sort::default()).pop().map(|g| g.header);
    let mut notes: Vec<String> = Vec::new();

    let title = match resource {
        Resource::Disk(number) => {
            if !tracing {
                notes.push("Execute como administrador para ver o processo e o arquivo responsáveis.".to_string());
            } else if let Some(top) = &top {
                notes.push(format!(
                    "Principal causa: {}, com {}% do tempo de disco. Arquivo mais acessado: {}.",
                    top.label(),
                    fixed0(top.impact),
                    top.detail
                ));
                notes.extend(Some(file_hints::explain(&top.detail)).filter(|x| !x.is_empty()).map(String::from));
            }
            if severity != Severity::Ok {
                let samples = || window.iter().filter_map(|s| s.disk(number));
                let throughput = mean(samples().map(|d| d.read_bps + d.write_bps));
                let latency = mean(samples().map(|d| d.latency_ms).filter(|&ms| ms > 0.0));
                if latency > 50.0 && throughput < f64::from(20 << 20) {
                    notes.push(format!(
                        "O disco está ocupado, mas transfere só {}, com resposta de {} ms. \
                         Isso é típico de muitos acessos pequenos em HD ou de disco com defeito: confira o estado SMART.",
                        rate(throughput),
                        fixed0(latency)
                    ));
                }
            }
            let name = last.disk(number).map_or("Disco", |d| &d.name);
            format!("{name} está {}% ocupado", fixed0(percent))
        }
        Resource::Cpu => {
            if let Some(top) = &top {
                let services =
                    if top.detail.is_empty() { String::new() } else { format!(" Serviços: {}.", top.detail) };
                notes.push(format!(
                    "Maior consumidor: {}, com {} da CPU.{services}",
                    top.label(),
                    percent1(top.impact)
                ));
            }
            let processors = win::processor_count();
            let one_core = 100.0 / f64::from(processors);
            let stuck = candidates(resource, window)
                .0
                .into_iter()
                .find(|c| c.impact >= one_core * 0.9 && c.impact <= one_core * 1.1);
            if let (true, Some(stuck)) = (processors > 2, stuck) {
                notes.push(format!(
                    "{} usa o equivalente a um núcleo inteiro. Pode ser um programa limitado a uma thread ou preso em \
                     um loop: ele fica lento mesmo com CPU total baixa.",
                    stuck.name
                ));
                if severity == Severity::Ok {
                    severity = Severity::Warning;
                }
            }
            format!("CPU em {}%", fixed0(percent))
        }
        Resource::Memory => {
            notes.push(format!("Maiores consumidores (memória privada): {}.", largest_programs(last)));
            let commit = share(last.commit_used as f64, last.commit_limit as f64);
            if commit >= 90.0 {
                notes.push(format!(
                    "A memória confirmada está em {}% do limite. Ao chegar a 100%, programas começam a falhar.",
                    fixed0(commit)
                ));
                severity = Severity::Critical;
            }
            if percent >= 80.0 && mean(window.iter().map(|s| s.pages_input_per_sec)) > 500.0 {
                notes.push(
                    "O Windows está lendo muitas páginas do disco. A falta de RAM pode estar causando também o uso alto de disco."
                        .to_string(),
                );
            }
            let growing = last.processes.values().map(|p| (p, growth(p, window))).max_by(|x, y| x.1.total_cmp(&y.1));
            if let Some((p, bytes)) = growing.filter(|x| x.1 > f64::from(200 << 20)) {
                notes.push(format!(
                    "{} (PID {}) cresceu {} no período. Se isso não parar, pode ser vazamento de memória.",
                    p.name,
                    p.pid,
                    size(bytes)
                ));
            }
            format!(
                "Memória em {}% ({} de {})",
                fixed0(percent),
                size(last.memory_total.saturating_sub(last.memory_available) as f64),
                size(last.memory_total as f64)
            )
        }
        Resource::Gpu => {
            if let Some(top) = top.filter(|t| t.impact >= 0.5) {
                notes.push(format!(
                    "Maior consumidor: {}, com {}% no mecanismo {}.",
                    top.label(),
                    fixed0(top.impact),
                    top.b
                ));
            }
            format!("GPU em {}%", fixed0(percent))
        }
        Resource::Network => {
            if !tracing {
                notes.push("Execute como administrador para ver o processo e o destino responsáveis.".to_string());
            } else if let Some(top) = &top {
                notes.push(format!(
                    "Maior tráfego: {}, com {}% do total. Principal destino: {}.",
                    top.label(),
                    fixed0(top.impact),
                    top.detail
                ));
            }
            if last.link_bps > 0.0 {
                notes.push(format!(
                    "O percentual é relativo à velocidade do adaptador ({} Mbps). \
                     Se sua internet for mais lenta que isso, ela pode saturar antes.",
                    fixed0(last.link_bps / 1e6)
                ));
            }
            format!(
                "{}: ↓ {}  ↑ {}",
                last.adapter_name,
                rate(mean(window.iter().map(|s| s.net_received_bps))),
                rate(mean(window.iter().map(|s| s.net_sent_bps)))
            )
        }
    };
    Diagnosis { severity, title, text: notes.join("\n") }
}

/// Soma por programa: navegadores, por exemplo, dividem a memória em dezenas de processos.
fn largest_programs(last: &Snapshot) -> String {
    let mut programs: Vec<(&str, usize, i64)> = group_by(last.processes.values(), |p| p.name.as_str())
        .into_iter()
        .map(|(name, list)| (name, list.len(), list.iter().map(|p| p.private_bytes).sum()))
        .collect();
    programs.sort_by_key(|p| std::cmp::Reverse(p.2));
    let texts: Vec<String> = programs
        .iter()
        .take(3)
        .map(|(name, count, bytes)| {
            let processes = if *count > 1 { format!(" em {count} processos") } else { String::new() };
            format!("{name} ({}{processes})", size(*bytes as f64))
        })
        .collect();
    texts.join(", ")
}

fn seconds_of(window: Window) -> f64 {
    window.iter().map(|s| s.seconds).sum::<f64>().max(0.001)
}

fn disk_io_of<'a>(disk: i32, window: Window<'a>) -> Vec<&'a DiskIo> {
    window.iter().flat_map(|s| &s.disk_io).filter(|x| x.disk == disk).collect()
}

fn net_io_of<'a>(window: Window<'a>) -> Vec<&'a NetIo> {
    window.iter().flat_map(|s| &s.net_io).collect()
}

fn traffic(io: &NetIo) -> f64 {
    (io.sent + io.received) as f64
}

fn mean(values: impl Iterator<Item = f64>) -> f64 {
    let (sum, count) = values.fold((0.0, 0u32), |(sum, count), x| (sum + x, count + 1));
    if count == 0 { 0.0 } else { sum / f64::from(count) }
}

fn average(pid: i32, window: Window, value: impl Fn(&ProcStat) -> f64) -> f64 {
    mean(window.iter().map(|s| s.processes.get(&pid).map_or(0.0, &value)))
}

/// Quanto a memória privada cresceu desde o início do período.
fn growth(process: &ProcStat, window: Window) -> f64 {
    window
        .first()
        .and_then(|s| s.processes.get(&process.pid))
        .filter(|first| first.name == process.name)
        .map_or(0.0, |first| (process.private_bytes - first.private_bytes) as f64)
}

/// O processo pode já ter encerrado; procura do mais recente para o mais antigo.
fn name_of(pid: i32, window: Window) -> String {
    if let Some(p) = window.iter().rev().find_map(|s| s.processes.get(&pid)) {
        return p.name.clone();
    }
    if pid <= 0 {
        return "(não identificado)".to_string();
    }
    match process_details::remembered_name(pid) {
        Some(name) => name + ENDED_SUFFIX,
        None => "(processo encerrado)".to_string(),
    }
}

fn share(value: f64, total: f64) -> f64 {
    if total <= 0.0 { 0.0 } else { 100.0 * value / total }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::models::DiskStat;

    const MB: i64 = 1 << 20;

    fn process(pid: i32, name: &str, cpu: f64, memory_mb: i64) -> (i32, ProcStat) {
        let stat = ProcStat {
            pid,
            name: name.to_string(),
            cpu_percent: cpu,
            working_set: memory_mb * MB,
            private_bytes: memory_mb * MB,
            ..Default::default()
        };
        (pid, stat)
    }

    fn io(pid: i32, file: &str, ms: f64, via_cache: bool) -> DiskIo {
        DiskIo { pid, disk: 0, file: file.into(), via_cache, read_bytes: 2048, write_bytes: 0, service_ms: ms }
    }

    fn window() -> Vec<Arc<Snapshot>> {
        let snapshot = |leak: i64| Snapshot {
            seconds: 1.0,
            cpu_percent: 40.0,
            memory_total: 1000 * MB as u64,
            memory_available: 500 * MB as u64,
            commit_limit: 2000,
            commit_used: 1000,
            disks: vec![DiskStat {
                number: 0,
                name: "C:".into(),
                busy_percent: 90.0,
                latency_ms: 80.0,
                ..Default::default()
            }],
            processes: [
                process(10, "nav", 5.0, 100),
                process(11, "nav", 9.0, 50),
                process(20, "Editor", 12.0, 100 + leak),
            ]
            .into(),
            disk_io: vec![
                io(10, r"C:\a", 10.0, false),
                io(11, r"C:\pagefile.sys", 60.0, true),
                io(20, r"C:\b", 30.0, false),
            ],
            net_io: vec![NetIo { pid: 20, remote: "8.8.8.8:443".into(), sent: 0, received: 4096 }],
            ..Default::default()
        };
        vec![Arc::new(snapshot(0)), Arc::new(snapshot(300))]
    }

    #[test]
    fn groups_by_program_and_sorts() {
        let window = window();
        let groups = rank(Resource::Cpu, &window, 40, Sort::default());
        assert_eq!(groups[0].header.name_text(), "nav (2)");
        assert_eq!(groups[0].header.impact, 14.0);
        assert_eq!(groups[0].children.iter().map(|c| c.pid).collect::<Vec<_>>(), [11, 10]);
        assert!(groups[1].children.is_empty());

        let by_name = rank(Resource::Cpu, &window, 1, Sort { key: SortKey::Name, descending: false });
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].header.label(), "Editor (PID 20)");
    }

    #[test]
    fn memory_shows_growth() {
        let groups = rank(Resource::Memory, &window(), 40, Sort { key: SortKey::Detail, descending: true });
        assert_eq!((groups[0].header.name.as_str(), groups[0].header.detail.as_str()), ("Editor", "+300,0 MB"));
        assert_eq!(groups[1].header.detail, "estável");
        let diagnosis = diagnose(Resource::Memory, &window(), true);
        assert!(diagnosis.text.contains("Editor (PID 20) cresceu 300,0 MB"), "{}", diagnosis.text);
    }

    #[test]
    fn disk_points_to_process_and_file() {
        let window = window();
        let top = &rank(Resource::Disk(0), &window, 40, Sort::default())[0].header;
        assert_eq!((top.label().as_str(), top.detail.as_str()), ("nav (2 processos)", r"C:\pagefile.sys"));
        assert_eq!((top.impact, top.a.as_str()), (70.0, "4,0 KB/s"));

        let diagnosis = diagnose(Resource::Disk(0), &window, true);
        assert_eq!((diagnosis.severity, diagnosis.title.as_str()), (Severity::Critical, "C: está 90% ocupado"));
        for expected in ["com 70% do tempo de disco", "falta de RAM", "resposta de 80 ms"] {
            assert!(diagnosis.text.contains(expected), "{}", diagnosis.text);
        }
        assert!(diagnose(Resource::Disk(0), &window, false).text.contains("Execute como administrador"));
    }

    #[test]
    fn items_follow_selection() {
        let window = window();
        let files = |selection: Option<Selection>| -> Vec<String> {
            items(Resource::Disk(0), &window, selection.as_ref(), 60).into_iter().map(|i| i.item).collect()
        };
        assert_eq!(files(None), [r"C:\pagefile.sys", r"C:\b", r"C:\a"]);
        assert_eq!(files(Some(Selection { pid: None, name: "nav".into() })), [r"C:\pagefile.sys", r"C:\a"]);
        assert_eq!(files(Some(Selection { pid: Some(10), name: "nav".into() })), [r"C:\a"]);
        assert!(items(Resource::Disk(0), &window, None, 1)[0].note.ends_with("em nome deste processo."));
        assert!(items(Resource::Disk(1), &window, None, 60).is_empty());
        assert_eq!(items(Resource::Network, &window, None, 60)[0].a, "4,0 KB/s");
    }

    #[test]
    fn detects_program_stuck_in_one_core() {
        let one_core = 100.0 / f64::from(win::processor_count());
        let snapshot =
            Snapshot { seconds: 1.0, processes: [process(7, "preso", one_core, 1)].into(), ..Default::default() };
        let diagnosis = diagnose(Resource::Cpu, &[Arc::new(snapshot)], true);
        assert_eq!(diagnosis.text.contains("núcleo inteiro"), win::processor_count() > 2);
    }

    #[test]
    fn empty_window_does_not_panic() {
        assert!(rank(Resource::Cpu, &[], 40, Sort::default()).is_empty());
        assert!(items(Resource::Network, &[], None, 60).is_empty());
        assert_eq!(diagnose(Resource::Memory, &[], true).title, "Coletando dados…");
    }
}
