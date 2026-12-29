use std::collections::{HashSet, VecDeque};
use std::os::windows::process::CommandExt;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Button, Color32, ComboBox, Frame, Id, Key, Label, Layout, Margin, Modal, Panel, Rect,
    RichText, ScrollArea, Sense, Shape, Stroke, StrokeKind, Ui, UiBuilder, ViewportCommand, pos2, vec2,
};
use egui_extras::{Column, TableBuilder};
use windows::Win32::Foundation::WAIT_TIMEOUT;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess,
    WaitForSingleObject,
};

use super::{chart, theme};
use crate::analysis::analyzer::{self, Diagnosis, Headers, ItemRow, ProcessRow, Selection, Severity, Sort, SortKey};
use crate::analysis::process_knowledge::ENDED_SUFFIX;
use crate::analysis::process_profile::{self, ProfileRow};
use crate::analysis::report;
use crate::collector::models::{ProcStat, Resource, Snapshot};
use crate::collector::sampler::Sampler;
use crate::collector::{hardware, process_details, process_list};
use crate::text::{fixed0, percent1};
use crate::win::{self, OwnedHandle};

const SERVICES_INTERVAL: Duration = Duration::from_secs(30);
const NOTICE_DURATION: Duration = Duration::from_secs(4);
const PROCESS_LIMIT: usize = 40;
const ITEM_LIMIT: usize = 60;
const KILL_TITLE: &str = "Finalizar processo";

enum Message {
    Sampled(Box<Snapshot>),
    /// Dados lentos da ficha do processo ficaram prontos.
    DetailsLoaded,
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Items,
    About,
}

struct Card {
    resource: Resource,
    title: String,
    model: String,
    value: String,
    temperature: String,
    culprit: String,
    severity: Severity,
}

/// Linha da tabela de processos.
struct Row {
    process: ProcessRow,
    is_expanded: bool,
}

/// Tudo o que a tela mostra. Só é recalculado quando os dados ou as escolhas mudam,
/// e não a cada quadro desenhado.
struct View {
    cards: Vec<Card>,
    diagnosis: Diagnosis,
    hardware: String,
    history: Vec<f64>,
    headers: Headers,
    rows: Vec<Row>,
    items: Vec<ItemRow>,
    profile: Vec<ProfileRow>,
    updated_at: String,
}

/// Ações pedidas durante o desenho e executadas depois dele.
enum Action {
    SelectResource(Resource),
    SelectProcess(Selection),
    ClearSelection,
    Expand(String, bool),
    SortBy(Sort),
    CopyReport,
    OpenFolder,
    AskKill,
    ConfirmKill,
    CloseDialog,
    Search,
    Elevate,
}

enum Dialog {
    /// O handle aberto impede que o PID seja reutilizado enquanto a confirmação está na tela.
    ConfirmKill {
        process: OwnedHandle,
        text: String,
    },
    Info(String),
}

pub struct App {
    ctx: egui::Context,
    sampler: Sampler,
    sender: Sender<Message>,
    messages: Receiver<Message>,
    history: VecDeque<Arc<Snapshot>>,
    view: Option<View>,
    is_dirty: bool,

    window_seconds: usize,
    is_paused: bool,
    resource: Resource,
    selected: Option<Selection>,
    expanded: HashSet<String>,
    sort: Sort,
    tab: Tab,
    /// Linha que deve ficar visível no próximo quadro.
    scroll_to: Option<usize>,
    notice: Option<(String, Instant)>,
    dialog: Option<Dialog>,
}

impl App {
    pub fn new(ctx: &egui::Context) -> Self {
        theme::apply(ctx);
        std::thread::spawn(|| {
            loop {
                process_details::refresh_services();
                std::thread::sleep(SERVICES_INTERVAL);
            }
        });
        let (sender, messages) = mpsc::channel();
        let (sampled, repaint) = (sender.clone(), ctx.clone());
        let sampler = Sampler::start(move |snapshot| {
            let _ = sampled.send(Message::Sampled(Box::new(snapshot)));
            repaint.request_repaint();
        });
        Self {
            ctx: ctx.clone(),
            sampler,
            sender,
            messages,
            history: VecDeque::new(),
            view: None,
            is_dirty: false,
            window_seconds: 10,
            is_paused: false,
            resource: Resource::Cpu,
            selected: None,
            expanded: HashSet::new(),
            sort: Sort::default(),
            tab: Tab::About,
            scroll_to: None,
            notice: None,
            dialog: None,
        }
    }

    fn receive(&mut self) {
        while let Ok(message) = self.messages.try_recv() {
            match message {
                Message::Sampled(_) if self.is_paused => {}
                Message::Sampled(snapshot) => {
                    self.history.push_back(Arc::from(snapshot));
                    if self.history.len() > chart::CAPACITY {
                        self.history.pop_front();
                    }
                    self.is_dirty = true;
                }
                Message::DetailsLoaded => self.is_dirty = true,
            }
        }
    }

    fn current_window(&self) -> Vec<Arc<Snapshot>> {
        let skip = self.history.len().saturating_sub(self.window_seconds);
        self.history.iter().skip(skip).cloned().collect()
    }

    fn refresh(&mut self) {
        self.is_dirty = false;
        let window = self.current_window();
        let Some(last) = window.last() else { return };
        let tracing = self.sampler.trace().is_running();

        let resources = report::resources(last);
        if !resources.contains(&self.resource) {
            // Por exemplo, um disco USB que foi removido.
            self.resource = resources[0];
            self.selected = None;
            self.sort = Sort::default();
            self.tab = Tab::About;
        }

        let mut rows = Vec::new();
        for group in analyzer::rank(self.resource, &window, PROCESS_LIMIT, self.sort) {
            let is_expanded = group.header.is_group() && self.expanded.contains(&group.header.name);
            rows.push(Row { process: group.header, is_expanded });
            if is_expanded {
                rows.extend(group.children.into_iter().map(|process| Row { process, is_expanded: false }));
            }
        }

        let profile = self.selected.as_ref().map_or_else(Vec::new, |selected| {
            let (sender, ctx) = (self.sender.clone(), self.ctx.clone());
            process_profile::build(&selected.name, selected.pid, &members_of(selected, last), move || {
                let _ = sender.send(Message::DetailsLoaded);
                ctx.request_repaint();
            })
        });

        self.view = Some(View {
            cards: resources.iter().map(|&r| build_card(r, &window, last, tracing)).collect(),
            diagnosis: analyzer::diagnose(self.resource, &window, tracing),
            hardware: hardware::get(self.resource, last).details,
            history: self.history.iter().map(|s| s.percent_of(self.resource)).collect(),
            headers: analyzer::headers(self.resource),
            rows,
            items: analyzer::items(self.resource, &window, self.selected.as_ref(), ITEM_LIMIT),
            profile,
            updated_at: format!("Atualizado às {}", last.time.time()),
        });
    }

    fn notify(&mut self, text: impl Into<String>) {
        self.notice = Some((text.into(), Instant::now()));
        self.ctx.request_repaint_after(NOTICE_DURATION);
    }

    fn run(&mut self, action: Action) {
        match action {
            Action::SelectResource(resource) => {
                if resource == self.resource {
                    return;
                }
                self.resource = resource;
                self.selected = None;
                self.sort = Sort::default();
                self.scroll_to = Some(0);
                // Disco e rede abrem nos arquivos/conexões; a aba escolhida depois é mantida.
                self.tab = if resource.needs_trace() { Tab::Items } else { Tab::About };
            }
            Action::SelectProcess(selection) => self.selected = Some(selection),
            Action::ClearSelection => self.selected = None,
            Action::Expand(name, true) => {
                self.expanded.insert(name);
            }
            Action::Expand(name, false) => {
                self.expanded.remove(&name);
                // Ao recolher, a seleção de um processo oculto passa para o grupo.
                if let Some(selected) = self.selected.as_mut().filter(|s| s.name == name) {
                    selected.pid = None;
                }
            }
            Action::SortBy(sort) => {
                self.sort = sort;
                self.scroll_to = Some(0);
            }
            Action::CopyReport => {
                self.ctx.copy_text(report::build(&self.current_window(), self.sampler.trace()));
                self.notify("Relatório copiado");
            }
            Action::OpenFolder => self.open_folder(),
            Action::AskKill => self.dialog = self.ask_kill(),
            Action::ConfirmKill => {
                if let Some(Dialog::ConfirmKill { process, .. }) = self.dialog.take() {
                    self.dialog = kill(&process).err().map(Dialog::Info);
                }
            }
            Action::CloseDialog => self.dialog = None,
            Action::Search => {
                if let Some(selected) = &self.selected {
                    let name = selected.name.strip_suffix(ENDED_SUFFIX).unwrap_or(&selected.name);
                    let query = encode_url(&format!("{name}.exe o que é processo Windows"));
                    win::shell_execute("open", &format!("https://www.google.com/search?q={query}"));
                }
            }
            Action::Elevate => {
                // Se o usuário cancelar o UAC, o app continua aberto.
                if let Some(path) = std::env::current_exe().ok().as_ref().and_then(|p| p.to_str())
                    && win::shell_execute("runas", path)
                {
                    self.ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
        self.is_dirty = true;
    }

    fn open_folder(&mut self) {
        let path = self.selected.as_ref().zip(self.history.back()).and_then(|(selected, last)| {
            members_of(selected, last).first().and_then(|p| process_details::path_of(p.pid))
        });
        let opened = path.is_some_and(|path| {
            std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{path}\"")).spawn().is_ok()
        });
        if !opened {
            self.notify("Local do programa não disponível");
        }
    }

    fn ask_kill(&self) -> Option<Dialog> {
        let Selection { pid: Some(pid), name } = self.selected.as_ref()? else { return None };
        let info = |text: String| Some(Dialog::Info(text));
        let ended = || info("Este processo já foi encerrado.".to_string());
        // Abre primeiro e confere depois: com o handle aberto, o PID não muda de dono.
        let access = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;
        let process = unsafe { OpenProcess(access, false, *pid as u32) }.map(OwnedHandle);
        let is_same = process_list::read().is_ok_and(|list| list.iter().any(|p| p.pid == *pid && p.name == *name));
        let process = match process {
            _ if !is_same => return ended(),
            Ok(process) => process,
            Err(error) => return info(refusal(&error)),
        };
        if !is_alive(&process) {
            return ended();
        }
        let services = process_details::service_names(*pid);
        let warning = if services.is_empty() {
            String::new()
        } else {
            format!("\n\nServiços que serão interrompidos: {services}")
        };
        let text = format!(
            "Finalizar {name} (PID {pid})?\n\nDados não salvos serão perdidos. \
             Finalizar processos do Windows pode travar ou reiniciar o computador.{warning}"
        );
        Some(Dialog::ConfirmKill { process, text })
    }

    fn admin_bar(&self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let trace = self.sampler.trace();
        // Sem amostras ainda, o rastreamento pode só não ter começado.
        if self.view.is_none() || trace.is_running() {
            return;
        }
        let error = trace.error().unwrap_or_default();
        Frame::new()
            .fill(theme::WARNING.gamma_multiply(0.2))
            .corner_radius(theme::RADIUS)
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !win::is_elevated() && ui.button("Reiniciar como administrador").clicked() {
                            actions.push(Action::Elevate);
                        }
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            let text = format!("Arquivos no disco e tráfego por processo indisponíveis: {error}.");
                            ui.add(Label::new(text).truncate());
                        });
                    });
                });
            });
        ui.add_space(10.0);
    }

    fn toolbar(&mut self, ui: &mut Ui, actions: &mut Vec<Action>) {
        ui.horizontal(|ui| {
            ui.label("Média dos últimos");
            let previous = self.window_seconds;
            ComboBox::from_id_salt("window").width(80.0).selected_text(format!("{previous} s")).show_ui(ui, |ui| {
                for seconds in [2, 10, 60] {
                    ui.selectable_value(&mut self.window_seconds, seconds, format!("{seconds} s"));
                }
            });
            self.is_dirty |= previous != self.window_seconds;

            ui.add_space(8.0);
            ui.label("Ordenar por");
            let headers = analyzer::headers(self.resource);
            let label = |key: SortKey| match key {
                SortKey::Impact => format!("{} (mais onerosos)", headers.impact),
                _ => headers.of(key).to_string(),
            };
            ComboBox::from_id_salt("sort")
                .width(230.0)
                .selected_text(label(self.sort.key))
                .show_ui(ui, |ui| {
                    for &key in analyzer::sort_keys(self.resource) {
                        if ui.selectable_label(key == self.sort.key, label(key)).clicked() {
                            actions.push(Action::SortBy(Sort { key, descending: key.descends_by_default() }));
                        }
                    }
                })
                .response
                .on_hover_text("Você também pode clicar no título de uma coluna; clique de novo para inverter");

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .button("Copiar relatório")
                    .on_hover_text("Copia o diagnóstico de todos os recursos, pronto para colar em um chamado")
                    .clicked()
                {
                    actions.push(Action::CopyReport);
                }
                if ui
                    .add(Button::new("Pausar").selected(self.is_paused))
                    .on_hover_text("Congela a tela para investigar um pico")
                    .clicked()
                {
                    self.is_paused = !self.is_paused;
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.add_space(8.0);
                    let status = match (&self.notice, &self.view) {
                        (Some((text, _)), _) => text,
                        (None, Some(view)) => &view.updated_at,
                        (None, None) => "",
                    };
                    ui.add(Label::new(RichText::new(status).color(theme::MUTED)).truncate());
                });
            });
        });
    }

    fn resources(&self, ui: &mut Ui, view: &View, actions: &mut Vec<Action>) {
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            for card in &view.cards {
                if show_card(ui, card, card.resource == self.resource) {
                    actions.push(Action::SelectResource(card.resource));
                }
            }
        });
    }

    fn diagnosis(&self, ui: &mut Ui, view: &View) {
        let card = Frame::new()
            .fill(theme::PANEL)
            .corner_radius(theme::RADIUS)
            .inner_margin(Margin { left: 18, right: 14, top: 10, bottom: 10 })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 3.0;
                let color = theme::severity_color(view.diagnosis.severity);
                ui.label(RichText::new(&view.diagnosis.title).font(theme::semibold(20.0)).color(color));
                if !view.hardware.is_empty() {
                    ui.label(RichText::new(&view.hardware).color(theme::MUTED));
                }
                if !view.diagnosis.text.is_empty() {
                    ui.label(&view.diagnosis.text);
                }
            });
        let rect = card.response.rect;
        let stripe = Rect::from_min_size(rect.min, vec2(4.0, rect.height()));
        ui.painter().rect_filled(stripe, 2.0, theme::resource_color(self.resource));
    }

    fn process_table(&mut self, ui: &mut Ui, view: &View, actions: &mut Vec<Action>) {
        ui.painter().rect_filled(ui.max_rect(), theme::RADIUS, theme::PANEL);
        let color = theme::resource_color(self.resource);
        let mut table = table(ui, "processes")
            .sense(Sense::click())
            .column(column(230.0))
            .column(column(70.0))
            .column(column(150.0))
            .column(column(140.0))
            .column(column(140.0))
            .column(Column::remainder().clip(true).at_least(80.0));
        if let Some(row) = self.scroll_to.take() {
            table = table.scroll_to_row(row, None);
        }
        table
            .header(32.0, |mut header| {
                for key in SortKey::COLUMNS {
                    let (_, response) = header.col(|ui| {
                        let arrow = (key == self.sort.key).then_some(self.sort.descending);
                        header_cell(ui, view.headers.of(key), arrow);
                    });
                    if response.clicked()
                        && let Some(sort) = self.sort_after_click(key)
                    {
                        actions.push(Action::SortBy(sort));
                    }
                }
            })
            .body(|body| {
                body.rows(34.0, view.rows.len(), |mut table_row| {
                    let Row { process, is_expanded } = &view.rows[table_row.index()];
                    let selection = process.selection();
                    table_row.set_selected(self.selected.as_ref() == Some(&selection));
                    let mut arrow_clicked = false;
                    table_row.col(|ui| arrow_clicked = name_cell(ui, process, *is_expanded));
                    table_row.col(|ui| {
                        if !process.is_group() {
                            cell(ui, &process.pid.to_string());
                        }
                    });
                    table_row.col(|ui| impact_cell(ui, process.impact, color));
                    table_row.col(|ui| cell(ui, &process.a));
                    table_row.col(|ui| cell(ui, &process.b));
                    table_row.col(|ui| cell(ui, &process.detail));

                    let response = table_row.response();
                    if arrow_clicked || (process.is_group() && response.double_clicked()) {
                        actions.push(Action::Expand(process.name.clone(), !is_expanded));
                    } else if response.clicked() {
                        actions.push(Action::SelectProcess(selection));
                    }
                });
            });
    }

    fn sort_after_click(&self, key: SortKey) -> Option<Sort> {
        // "Núcleos usados" e "Em RAM" são o mesmo dado da coluna de impacto, em outra unidade.
        let key = match (key, self.resource) {
            (SortKey::A, Resource::Cpu | Resource::Memory) => SortKey::Impact,
            _ => key,
        };
        let descending = if key == self.sort.key { !self.sort.descending } else { key.descends_by_default() };
        analyzer::sort_keys(self.resource).contains(&key).then_some(Sort { key, descending })
    }

    fn detail_bar(&self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let selected = self.selected.as_ref();
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let can_kill = selected.and_then(|s| s.pid).is_some_and(|pid| pid > 4);
            let mut kill = ui.add_enabled(can_kill, Button::new(KILL_TITLE));
            if selected.is_some_and(|s| s.pid.is_none()) {
                kill = kill.on_disabled_hover_text("Expanda o grupo e escolha um processo");
            }
            if kill.clicked() {
                actions.push(Action::AskKill);
            }
            if ui.add_enabled(selected.is_some(), Button::new("Abrir local do programa")).clicked() {
                actions.push(Action::OpenFolder);
            }
            if ui.add_enabled(selected.is_some(), Button::new("Ver todos")).clicked() {
                actions.push(Action::ClearSelection);
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                let title = match selected {
                    None => "Todos os processos".to_string(),
                    Some(Selection { pid: None, name }) => format!("{name} (grupo inteiro)"),
                    Some(Selection { pid: Some(pid), name }) => format!("{name} (PID {pid})"),
                };
                ui.add(Label::new(RichText::new(title).font(theme::semibold(14.0))).truncate());
            });
        });
    }

    fn details(&mut self, ui: &mut Ui, view: &View, actions: &mut Vec<Action>) {
        let has_items = self.resource.needs_trace();
        let is_disk = matches!(self.resource, Resource::Disk(_));
        ui.horizontal(|ui| {
            if has_items {
                ui.selectable_value(&mut self.tab, Tab::Items, if is_disk { "Arquivos" } else { "Conexões" });
            }
            ui.selectable_value(&mut self.tab, Tab::About, "O que é este processo");
        });
        let rect = ui.available_rect_before_wrap();
        ui.painter().rect_filled(rect, theme::RADIUS, theme::PANEL);
        if has_items && self.tab == Tab::Items {
            item_table(ui, view, is_disk, theme::resource_color(self.resource));
        } else {
            self.about(ui, view, actions);
        }
    }

    fn about(&self, ui: &mut Ui, view: &View, actions: &mut Vec<Action>) {
        Frame::new().inner_margin(Margin::symmetric(10, 8)).show(ui, |ui| {
            if self.selected.is_none() {
                ui.label("Selecione um processo na lista acima para ver o que ele é.");
                return;
            }
            Panel::bottom("search")
                .frame(Frame::new().inner_margin(Margin { top: 6, ..Margin::ZERO }))
                .show_separator_line(false)
                .show(ui, |ui| {
                    if ui
                        .button("Pesquisar na web")
                        .on_hover_text("Abre o navegador e pesquisa pelo nome do processo")
                        .clicked()
                    {
                        actions.push(Action::Search);
                    }
                });
            ScrollArea::vertical().id_salt(self.selected.as_ref().map(|s| (&s.name, s.pid))).auto_shrink(false).show(
                ui,
                |ui| {
                    for row in &view.profile {
                        let color = if row.is_warning { theme::CRITICAL } else { theme::TEXT };
                        let label_color = if row.is_warning { theme::CRITICAL } else { theme::MUTED };
                        ui.horizontal_top(|ui| {
                            let label = RichText::new(row.label).font(theme::semibold(14.0)).color(label_color);
                            ui.allocate_ui_with_layout(vec2(160.0, 20.0), Layout::left_to_right(Align::Min), |ui| {
                                ui.set_min_width(160.0);
                                ui.label(label);
                            });
                            ui.add(Label::new(RichText::new(&row.text).color(color)).wrap());
                        });
                    }
                },
            );
        });
    }

    fn show_dialog(&self, ui: &mut Ui, actions: &mut Vec<Action>) {
        let Some(dialog) = &self.dialog else { return };
        let response = Modal::new(Id::unique("dialog")).show(ui.ctx(), |ui| {
            ui.set_width(440.0);
            ui.label(RichText::new(KILL_TITLE).font(theme::semibold(16.0)));
            ui.add_space(4.0);
            let (Dialog::ConfirmKill { text, .. } | Dialog::Info(text)) = dialog;
            ui.label(text);
            ui.add_space(8.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if matches!(dialog, Dialog::Info(_)) {
                    if ui.button("OK").clicked() {
                        actions.push(Action::CloseDialog);
                    }
                    return;
                }
                if ui.button("Cancelar").clicked() {
                    actions.push(Action::CloseDialog);
                }
                if ui.button(RichText::new("Finalizar").color(theme::CRITICAL)).clicked() {
                    actions.push(Action::ConfirmKill);
                }
            });
        });
        if response.should_close() {
            actions.push(Action::CloseDialog);
        }
    }

    /// Setas: para cima e para baixo escolhem o processo; direita e esquerda expandem e recolhem.
    fn keyboard(&mut self, ui: &Ui, view: &View, actions: &mut Vec<Action>) {
        let is_busy =
            self.dialog.is_some() || ui.memory(|m| m.focused().is_some()) || egui::Popup::is_any_open(ui.ctx());
        if is_busy || view.rows.is_empty() {
            return;
        }
        let current = view.rows.iter().position(|r| Some(r.process.selection()) == self.selected);
        let pressed = |key| ui.input(|i| i.key_pressed(key));
        let target = match current {
            Some(row) if pressed(Key::ArrowDown) => Some((row + 1).min(view.rows.len() - 1)),
            Some(row) if pressed(Key::ArrowUp) => Some(row.saturating_sub(1)),
            None if pressed(Key::ArrowDown) => Some(0),
            _ => None,
        };
        if let Some(target) = target {
            self.scroll_to = Some(target);
            actions.push(Action::SelectProcess(view.rows[target].process.selection()));
        } else if let Some(row) = current.map(|i| &view.rows[i]).filter(|r| r.process.is_group()) {
            for (key, expand) in [(Key::ArrowRight, true), (Key::ArrowLeft, false)] {
                if pressed(key) && row.is_expanded != expand {
                    actions.push(Action::Expand(row.process.name.clone(), expand));
                }
            }
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.receive();
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        if self.is_dirty {
            self.refresh();
        }
        if self.notice.as_ref().is_some_and(|(_, since)| since.elapsed() >= NOTICE_DURATION) {
            self.notice = None;
        }

        let mut actions = Vec::new();
        // Retirada durante o desenho para que os métodos possam alterar o restante do estado.
        let view = self.view.take();
        if let Some(view) = &view {
            self.keyboard(ui, view, &mut actions);
        }
        let has_view = view.is_some();
        self.view = view;
        let root = Frame::new().fill(theme::BACKGROUND).inner_margin(12);
        egui::CentralPanel::default().frame(root).show(ui, |ui| {
            self.admin_bar(ui, &mut actions);
            self.toolbar(ui, &mut actions);
            ui.add_space(6.0);
            if !has_view {
                ui.centered_and_justified(|ui| ui.label(RichText::new("Coletando dados…").color(theme::MUTED)));
                return;
            }
            let Some(view) = self.view.take() else { return };
            let area = ui.available_rect_before_wrap();
            let (left, right) = area.split_left_right_at_x(area.left() + 260.0);
            region(ui, left, |ui| {
                ui.painter().rect_filled(left, theme::RADIUS, theme::PANEL);
                self.resources(ui, &view, &mut actions);
            });
            region(ui, right.with_min_x(right.left() + 12.0), |ui| {
                self.diagnosis(ui, &view);
                ui.add_space(6.0);
                chart::show(ui, 90.0, &view.history, theme::resource_color(self.resource));
                ui.add_space(6.0);

                const BAR: f32 = 46.0;
                let rest = ui.available_rect_before_wrap();
                let half = ((rest.height() - BAR) / 2.0).max(60.0);
                let (top, below) = rest.split_top_bottom_at_y(rest.top() + half);
                let (bar, bottom) = below.split_top_bottom_at_y(below.top() + BAR);
                region(ui, top, |ui| self.process_table(ui, &view, &mut actions));
                region(ui, bar, |ui| self.detail_bar(ui, &mut actions));
                region(ui, bottom, |ui| self.details(ui, &view, &mut actions));
            });
            self.view = Some(view);
        });
        self.show_dialog(ui, &mut actions);

        for action in actions {
            self.run(action);
        }
        if self.is_dirty {
            ui.ctx().request_repaint();
        }
    }

    fn on_exit(&mut self) {
        self.sampler.trace().stop();
    }
}

/// Desenha dentro de um retângulo fixo, sem vazar para fora dele.
fn region(ui: &mut Ui, rect: Rect, content: impl FnOnce(&mut Ui)) {
    let mut child = ui.new_child(UiBuilder::new().max_rect(rect).layout(Layout::top_down(Align::Min)));
    child.set_clip_rect(rect.intersect(ui.clip_rect()));
    content(&mut child);
}

fn table<'a>(ui: &'a mut Ui, id: &str) -> TableBuilder<'a> {
    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
    TableBuilder::new(ui)
        .id_salt(id)
        .auto_shrink(false)
        .min_scrolled_height(0.0)
        .max_scroll_height(f32::INFINITY)
        .cell_layout(Layout::left_to_right(Align::Center))
}

fn column(width: f32) -> Column {
    Column::initial(width).at_least(40.0).clip(true).resizable(true)
}

fn header_cell(ui: &mut Ui, text: &str, descending: Option<bool>) {
    let rect = ui.max_rect();
    ui.painter().rect_filled(rect, 0.0, theme::HEADER);
    ui.add_space(6.0);
    ui.add(Label::new(RichText::new(text).font(theme::semibold(14.0))).truncate().selectable(false));
    if let Some(descending) = descending {
        let center = pos2(rect.right() - 11.0, rect.center().y);
        let tip = if descending { 3.0 } else { -3.0 };
        let points = vec![center + vec2(-5.0, -tip), center + vec2(5.0, -tip), center + vec2(0.0, tip)];
        ui.painter().add(Shape::convex_polygon(points, theme::TEXT, Stroke::NONE));
    }
}

/// Texto longo é cortado com reticências e aparece inteiro ao passar o mouse.
fn cell(ui: &mut Ui, text: &str) {
    ui.add_space(6.0);
    ui.add(Label::new(text).truncate().selectable(false));
}

/// Retorna se a seta de expandir foi clicada.
fn name_cell(ui: &mut Ui, process: &ProcessRow, is_expanded: bool) -> bool {
    let (rect, _) = ui.allocate_exact_size(vec2(24.0, ui.available_height()), Sense::hover());
    let mut clicked = false;
    if process.is_group() {
        let response = ui
            .interact(rect, ui.scope_id().with(("expand", &process.name)), Sense::click())
            .on_hover_text("Expandir ou recolher");
        response.widget_info(|| {
            let label = format!("Expandir ou recolher {}", process.name);
            egui::WidgetInfo::labeled(egui::Role::Button, true, label)
        });
        let arrow = if is_expanded { "▾" } else { "▸" };
        ui.painter().text(rect.center(), Align2::CENTER_CENTER, arrow, theme::regular(16.0), theme::TEXT);
        clicked = response.clicked();
    }
    if process.is_child {
        ui.add_space(20.0);
    }
    let text = RichText::new(process.name_text());
    let text = if process.is_group() {
        text.font(theme::semibold(14.0))
    } else if process.is_child {
        text.color(theme::MUTED)
    } else {
        text
    };
    ui.add(Label::new(text).truncate().selectable(false));
    clicked
}

fn impact_cell(ui: &mut Ui, impact: f64, color: Color32) {
    let rect = ui.max_rect().shrink2(vec2(6.0, 4.0));
    let origin = rect.left_top() + vec2(0.0, -1.0);
    ui.painter().text(origin, Align2::LEFT_TOP, percent1(impact), theme::regular(14.0), theme::TEXT);
    let track = Rect::from_min_max(pos2(rect.left(), rect.bottom() - 4.0), rect.max);
    ui.painter().rect_filled(track, 2.0, theme::TRACK);
    let width = track.width() * (impact / 100.0).clamp(0.0, 1.0) as f32;
    ui.painter().rect_filled(Rect::from_min_size(track.min, vec2(width, track.height())), 2.0, color);
}

fn item_table(ui: &mut Ui, view: &View, is_disk: bool, color: Color32) {
    let headers = view.headers;
    let width = ui.available_width();
    let mut titles =
        vec![if is_disk { "Arquivo" } else { "Endereço remoto" }, "Processo", headers.impact, headers.a, headers.b];
    let mut table = table(ui, if is_disk { "files" } else { "connections" })
        .column(column((width - 455.0) * if is_disk { 0.6 } else { 0.95 }))
        .column(column(130.0))
        .column(column(135.0))
        .column(column(95.0));
    if is_disk {
        titles.push("O que significa");
        table = table.column(column(95.0));
    }
    table
        .column(Column::remainder().clip(true).at_least(80.0))
        .header(30.0, |mut header| {
            for title in titles {
                header.col(|ui| header_cell(ui, title, None));
            }
        })
        .body(|body| {
            body.rows(34.0, view.items.len(), |mut row| {
                let item = &view.items[row.index()];
                row.col(|ui| cell(ui, &item.item));
                row.col(|ui| cell(ui, &item.process));
                row.col(|ui| impact_cell(ui, item.impact, color));
                row.col(|ui| cell(ui, &item.a));
                row.col(|ui| cell(ui, &item.b));
                if is_disk {
                    row.col(|ui| cell(ui, &item.note));
                }
            });
        });
}

/// Retorna se o cartão foi clicado.
fn show_card(ui: &mut Ui, card: &Card, is_selected: bool) -> bool {
    let (outer, response) = ui.allocate_exact_size(vec2(ui.available_width(), 78.0), Sense::click());
    let rect = outer.shrink2(vec2(5.0, 1.0));
    let painter = ui.painter_at(outer);
    if is_selected || response.hovered() {
        painter.rect_filled(rect, theme::RADIUS, if is_selected { theme::SELECTED } else { theme::HOVERED });
    }
    if response.has_focus() {
        painter.rect_stroke(rect, theme::RADIUS, Stroke::new(1.0, theme::TEXT), StrokeKind::Inside);
    }
    let content = rect.shrink2(vec2(12.0, 11.0));
    let stripe = Rect::from_min_size(content.min, vec2(5.0, content.height()));
    painter.rect_filled(stripe, 2.0, theme::resource_color(card.resource));

    let has_temperature = !card.temperature.is_empty();
    let value_y = content.center().y - if has_temperature { 8.0 } else { 0.0 };
    let value = painter.text(
        pos2(content.right(), value_y),
        Align2::RIGHT_CENTER,
        &card.value,
        theme::semibold(18.0),
        theme::severity_color(card.severity),
    );
    let temperature = painter.text(
        pos2(content.right(), value_y + 18.0),
        Align2::RIGHT_CENTER,
        &card.temperature,
        theme::regular(11.5),
        theme::MUTED,
    );

    let left = stripe.right() + 10.0;
    let width = value.left().min(temperature.left()) - 6.0 - left;
    let mut y = content.top() - 1.0;
    for (text, font, color) in [
        (&card.title, theme::semibold(14.0), theme::TEXT),
        (&card.model, theme::regular(11.5), theme::TEXT.gamma_multiply(0.85)),
        (&card.culprit, theme::regular(11.5), theme::MUTED),
    ] {
        if text.is_empty() {
            continue;
        }
        let mut job = egui::text::LayoutJob::simple_singleline(text.clone(), font, color);
        job.wrap = egui::text::TextWrapping::truncate_at_width(width);
        let galley = painter.layout_job(job);
        let height = galley.size().y;
        painter.galley(pos2(left, y), galley, color);
        y += height + 1.0;
    }

    response.widget_info(|| {
        let label = format!("{} {}. {}", card.title, card.value, card.culprit);
        egui::WidgetInfo::selected(egui::Role::RadioButton, true, is_selected, label)
    });
    let clicked = response.clicked();
    if !card.model.is_empty() {
        response.on_hover_text(&card.model);
    }
    clicked
}

fn build_card(resource: Resource, window: &[Arc<Snapshot>], last: &Snapshot, tracing: bool) -> Card {
    let title = match resource {
        Resource::Cpu => "CPU".to_string(),
        Resource::Memory => "Memória".to_string(),
        Resource::Gpu => "GPU".to_string(),
        Resource::Network => format!("Rede ({})", last.adapter_name),
        Resource::Disk(number) => match last.disk(number) {
            // Um disco sem letra de unidade já se chama "Disco 1".
            Some(disk) if !disk.name.starts_with("Disco") => format!("Disco {}", disk.name),
            _ => format!("Disco {number}"),
        },
    };
    let culprit = match analyzer::rank(resource, window, 1, Sort::default()).pop() {
        Some(top) => format!("Maior uso: {}", top.header.name),
        None if resource.needs_trace() && !tracing => "requer administrador".to_string(),
        None => "sem atividade".to_string(),
    };
    let hardware = hardware::get(resource, last);
    Card {
        resource,
        title,
        value: format!("{}%", fixed0(last.percent_of(resource))),
        temperature: hardware.temperature_text(),
        model: hardware.model,
        culprit,
        severity: analyzer::diagnose(resource, window, tracing).severity,
    }
}

/// Processos da seleção ainda em execução, do maior para o menor.
fn members_of<'a>(selection: &Selection, last: &'a Snapshot) -> Vec<&'a ProcStat> {
    let mut members: Vec<&ProcStat> = last
        .processes
        .values()
        .filter(|p| p.name == selection.name && selection.pid.is_none_or(|pid| p.pid == pid))
        .collect();
    members.sort_by_key(|p| std::cmp::Reverse(p.working_set));
    members
}

fn is_alive(process: &OwnedHandle) -> bool {
    // SAFETY: o handle está aberto com PROCESS_SYNCHRONIZE.
    unsafe { WaitForSingleObject(process.0, 0) == WAIT_TIMEOUT }
}

fn kill(process: &OwnedHandle) -> Result<(), String> {
    if !is_alive(process) {
        return Err("Este processo já foi encerrado.".to_string());
    }
    // SAFETY: o handle está aberto com PROCESS_TERMINATE.
    unsafe { TerminateProcess(process.0, u32::MAX) }.map_err(|error| refusal(&error))
}

fn refusal(error: &windows::core::Error) -> String {
    format!("O Windows não permitiu finalizar: {}", error.message().trim())
}

fn encode_url(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_url() {
        assert_eq!(encode_url("a b.exe é&"), "a%20b.exe%20%C3%A9%26");
    }

    #[test]
    fn kills_only_living_process() {
        let mut child = std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let access = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
        let process = OwnedHandle(unsafe { OpenProcess(access, false, child.id()) }.unwrap());
        assert!(kill(&process).is_ok());
        child.wait().unwrap();
        assert_eq!(kill(&process).unwrap_err(), "Este processo já foi encerrado.");
    }
}
