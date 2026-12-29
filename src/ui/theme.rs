use std::sync::Arc;

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle, vec2,
};

use crate::analysis::analyzer::Severity;
use crate::collector::models::Resource;
use crate::win;

pub const BACKGROUND: Color32 = Color32::from_rgb(0x1E, 0x1C, 0x24);
pub const PANEL: Color32 = Color32::from_rgb(0x29, 0x27, 0x30);
pub const HEADER: Color32 = Color32::from_rgb(0x34, 0x31, 0x3C);
pub const TRACK: Color32 = Color32::from_rgb(0x4A, 0x47, 0x52);
pub const TEXT: Color32 = Color32::from_rgb(0xF2, 0xF2, 0xF4);
pub const MUTED: Color32 = Color32::from_rgb(0xB9, 0xB7, 0xC0);
pub const CRITICAL: Color32 = Color32::from_rgb(0xF0, 0x52, 0x52);
pub const WARNING: Color32 = Color32::from_rgb(0xF2, 0xA3, 0x3A);
/// Seleção neutra: uma cor de destaque poderia parecer um alarme.
pub const SELECTED: Color32 = Color32::from_rgb(0x4B, 0x48, 0x56);
pub const HOVERED: Color32 = Color32::from_rgb(0x35, 0x33, 0x3D);
pub const RADIUS: CornerRadius = CornerRadius::same(6);

const SEMIBOLD: &str = "semibold";

/// Cores dos grupos. Vermelho e amarelo ficam reservados para alertas.
pub fn resource_color(resource: Resource) -> Color32 {
    match resource {
        Resource::Cpu => Color32::from_rgb(0x4C, 0x9B, 0xE8),
        Resource::Memory => Color32::from_rgb(0xA7, 0x8B, 0xFA),
        Resource::Disk(_) => Color32::from_rgb(0x2D, 0xD4, 0xBF),
        Resource::Gpu => Color32::from_rgb(0xE8, 0x79, 0xC9),
        Resource::Network => Color32::from_rgb(0xA3, 0xD6, 0x5C),
    }
}

pub fn severity_color(severity: Severity) -> Color32 {
    match severity {
        Severity::Critical => CRITICAL,
        Severity::Warning => WARNING,
        Severity::Ok => TEXT,
    }
}

pub fn regular(size: f32) -> FontId {
    FontId::proportional(size)
}

pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

pub fn apply(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    ctx.set_theme(egui::Theme::Dark);
    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (TextStyle::Small, regular(11.5)),
            (TextStyle::Body, regular(14.0)),
            (TextStyle::Button, regular(14.0)),
            (TextStyle::Heading, semibold(20.0)),
            (TextStyle::Monospace, FontId::monospace(13.0)),
        ]
        .into();
        style.spacing.button_padding = vec2(12.0, 6.0);
        style.spacing.item_spacing = vec2(8.0, 6.0);
        style.spacing.interact_size.y = 30.0;

        let visuals = &mut style.visuals;
        visuals.panel_fill = BACKGROUND;
        visuals.window_fill = PANEL;
        visuals.override_text_color = Some(TEXT);
        visuals.selection.bg_fill = SELECTED;
        visuals.selection.stroke = Stroke::new(1.0, TEXT);
        let widgets = &mut visuals.widgets;
        for (state, fill) in [
            (&mut widgets.inactive, HEADER),
            (&mut widgets.hovered, SELECTED),
            (&mut widgets.active, TRACK),
            (&mut widgets.open, SELECTED),
        ] {
            state.bg_fill = fill;
            state.weak_bg_fill = fill;
            state.corner_radius = RADIUS;
            state.expansion = 0.0;
        }
        widgets.hovered.bg_stroke = Stroke::NONE;
    });
}

/// Fontes do próprio Windows; sem elas, valem as embutidas no egui.
fn fonts() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();
    let folder = win::windows_directory().join("Fonts");
    let mut load = |name: &str, file: &str| {
        std::fs::read(folder.join(file))
            .map(|bytes| fonts.font_data.insert(name.to_string(), Arc::new(FontData::from_owned(bytes))))
            .is_ok()
    };
    let has_regular = load("segoe", "segoeui.ttf");
    let has_semibold = load(SEMIBOLD, "seguisb.ttf");
    let has_symbols = load("symbols", "seguisym.ttf");

    let mut family = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    if has_symbols {
        family.insert(0, "symbols".to_string());
    }
    if has_regular {
        family.insert(0, "segoe".to_string());
    }
    fonts.families.insert(FontFamily::Proportional, family.clone());
    if has_semibold {
        family.insert(0, SEMIBOLD.to_string());
    }
    fonts.families.insert(FontFamily::Name(SEMIBOLD.into()), family);
    fonts
}
