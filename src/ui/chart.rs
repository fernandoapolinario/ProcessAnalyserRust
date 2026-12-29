use eframe::egui::{Color32, Mesh, Pos2, Sense, Shape, Stroke, Ui, pos2, vec2};

/// Quantidade de segundos no gráfico.
pub const CAPACITY: usize = 60;

/// Gráfico de área de 0 a 100% com os últimos 60 segundos.
pub fn show(ui: &mut Ui, height: f32, values: &[f64], color: Color32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover());
    let painter = ui.painter_at(rect.expand(1.0));
    for i in 0..=4 {
        let y = rect.top() + rect.height() * i as f32 / 4.0;
        painter.hline(rect.x_range(), y, Stroke::new(1.0, Color32::from_white_alpha(28)));
    }
    if values.len() < 2 {
        return;
    }

    let step = rect.width() / (CAPACITY - 1) as f32;
    let start = rect.right() - (values.len() - 1) as f32 * step;
    let points: Vec<Pos2> = values
        .iter()
        .enumerate()
        .map(|(i, v)| pos2(start + i as f32 * step, rect.bottom() - v.clamp(0.0, 100.0) as f32 / 100.0 * rect.height()))
        .collect();

    // A área é uma faixa de triângulos, pois o contorno não é convexo.
    let mut area = Mesh::default();
    let fill = color.gamma_multiply(0.22);
    for (i, point) in points.iter().enumerate() {
        area.colored_vertex(*point, fill);
        area.colored_vertex(pos2(point.x, rect.bottom()), fill);
        if i > 0 {
            let n = i as u32 * 2;
            area.add_triangle(n - 2, n - 1, n);
            area.add_triangle(n - 1, n, n + 1);
        }
    }
    painter.add(Shape::mesh(area));
    painter.add(Shape::line(points, Stroke::new(2.0, color)));
}
