//! Discord-like look for the egui UI: palette, fonts (Inter, SIL OFL, see assets/Inter-LICENSE.txt),
//! global style and the few custom widgets the egui defaults cannot draw (server rail, channel rows,
//! round avatars, flat coloured buttons, ...).
use eframe::egui::{
    self, pos2, vec2, Align2, Color32, FontFamily, FontId, Margin, Pos2, Rect, Response, RichText, Rounding, Sense, Shape, Stroke, Ui,
};

// ---- palette (Discord dark theme) ----
pub const RAIL: Color32 = Color32::from_rgb(30, 31, 34);
pub const SIDEBAR: Color32 = Color32::from_rgb(43, 45, 49);
pub const USERBAR: Color32 = Color32::from_rgb(35, 36, 40);
pub const CHAT: Color32 = Color32::from_rgb(49, 51, 56);
pub const INPUT: Color32 = Color32::from_rgb(56, 58, 64);
pub const FIELD: Color32 = Color32::from_rgb(30, 31, 34);
pub const MSG_HOVER: Color32 = Color32::from_rgb(46, 48, 53);
pub const ROW_HOVER: Color32 = Color32::from_rgb(53, 55, 60);
pub const ROW_SEL: Color32 = Color32::from_rgb(64, 66, 73);
pub const DIVIDER: Color32 = Color32::from_rgb(63, 65, 71);
pub const TEXT: Color32 = Color32::from_rgb(219, 222, 225);
pub const TEXT_HI: Color32 = Color32::from_rgb(242, 243, 245);
pub const MUTED: Color32 = Color32::from_rgb(148, 155, 164);
pub const DIM: Color32 = Color32::from_rgb(128, 132, 142);
pub const LABEL: Color32 = Color32::from_rgb(181, 186, 193);
pub const BLURPLE: Color32 = Color32::from_rgb(88, 101, 242);
pub const BLURPLE_HOVER: Color32 = Color32::from_rgb(71, 82, 196);
pub const GREEN: Color32 = Color32::from_rgb(35, 165, 90);
pub const GREEN_HOVER: Color32 = Color32::from_rgb(26, 135, 71);
pub const RED: Color32 = Color32::from_rgb(218, 55, 60);
pub const RED_HOVER: Color32 = Color32::from_rgb(161, 40, 41);
pub const YELLOW: Color32 = Color32::from_rgb(240, 178, 50);
pub const LINK: Color32 = Color32::from_rgb(0, 168, 252);
const GREY_BTN: Color32 = Color32::from_rgb(78, 80, 88);
const GREY_BTN_HOVER: Color32 = Color32::from_rgb(107, 109, 117);

static TOUCH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Phone layout: bigger rows, buttons and fields for fingers. Set every frame from the window width.
pub fn set_touch(on: bool) {
    TOUCH.store(on, std::sync::atomic::Ordering::Relaxed);
}

pub fn touch() -> bool {
    TOUCH.load(std::sync::atomic::Ordering::Relaxed)
}

/// A size that grows by a quarter in the phone layout.
fn tk(v: f32) -> f32 {
    if touch() { v * 1.25 } else { v }
}

pub fn bold_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

/// Semi-bold text (egui's own `strong()` only brightens the colour).
pub fn bold(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(bold_font(size))
}

/// Installs fonts, colours and spacing. Call once at start-up.
pub fn setup(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("inter".into(), egui::FontData::from_static(include_bytes!("../assets/Inter-Regular.otf")));
    fonts.font_data.insert("inter-semibold".into(), egui::FontData::from_static(include_bytes!("../assets/Inter-SemiBold.otf")));
    // egui's built-in fonts stay as fallback (symbols, emoji).
    let fallback = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mut regular = vec!["inter".to_string()];
    regular.extend(fallback.iter().cloned());
    fonts.families.insert(FontFamily::Proportional, regular);
    let mut semi = vec!["inter-semibold".to_string(), "inter".to_string()];
    semi.extend(fallback);
    fonts.families.insert(FontFamily::Name("bold".into()), semi);
    ctx.set_fonts(fonts);

    let mut v = egui::Visuals::dark();
    v.override_text_color = Some(TEXT);
    v.panel_fill = CHAT;
    v.window_fill = CHAT;
    v.extreme_bg_color = FIELD;
    v.faint_bg_color = MSG_HOVER;
    v.window_rounding = Rounding::same(8.0);
    v.window_stroke = Stroke::NONE;
    v.menu_rounding = Rounding::same(6.0);
    v.window_shadow = egui::epaint::Shadow { offset: vec2(0.0, 8.0), blur: 28.0, spread: 0.0, color: Color32::from_black_alpha(130) };
    v.popup_shadow = egui::epaint::Shadow { offset: vec2(0.0, 4.0), blur: 14.0, spread: 0.0, color: Color32::from_black_alpha(110) };
    v.selection.bg_fill = Color32::from_rgba_unmultiplied(88, 101, 242, 120);
    v.selection.stroke = Stroke::new(1.0, TEXT_HI);
    v.hyperlink_color = LINK;
    v.error_fg_color = Color32::from_rgb(250, 119, 124);
    v.warn_fg_color = YELLOW;
    let r4 = Rounding::same(4.0);
    v.widgets.noninteractive.bg_fill = CHAT;
    v.widgets.noninteractive.weak_bg_fill = CHAT;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, DIVIDER);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
    v.widgets.noninteractive.rounding = r4;
    v.widgets.inactive.bg_fill = GREY_BTN;
    v.widgets.inactive.weak_bg_fill = GREY_BTN;
    v.widgets.inactive.bg_stroke = Stroke::NONE;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_HI);
    v.widgets.inactive.rounding = r4;
    v.widgets.hovered.bg_fill = GREY_BTN_HOVER;
    v.widgets.hovered.weak_bg_fill = GREY_BTN_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::NONE;
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    v.widgets.hovered.rounding = r4;
    v.widgets.hovered.expansion = 0.0;
    v.widgets.active.bg_fill = Color32::from_rgb(128, 132, 142);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(128, 132, 142);
    v.widgets.active.bg_stroke = Stroke::NONE;
    v.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
    v.widgets.active.rounding = r4;
    v.widgets.active.expansion = 0.0;
    v.widgets.open.bg_fill = GREY_BTN;
    v.widgets.open.weak_bg_fill = GREY_BTN;
    v.widgets.open.rounding = r4;
    ctx.set_visuals(v);

    ctx.style_mut(|s| {
        use egui::TextStyle::*;
        s.text_styles.insert(Heading, bold_font(22.0));
        s.text_styles.insert(Body, FontId::proportional(15.0));
        s.text_styles.insert(Button, FontId::proportional(14.0));
        s.text_styles.insert(Small, FontId::proportional(12.0));
        s.text_styles.insert(Monospace, FontId::monospace(13.5));
        s.spacing.item_spacing = vec2(8.0, 6.0);
        s.spacing.button_padding = vec2(14.0, 7.0);
        s.spacing.interact_size = vec2(40.0, 30.0);
        s.spacing.window_margin = Margin::same(20.0);
        s.spacing.menu_margin = Margin::same(6.0);
        s.spacing.scroll = egui::style::ScrollStyle::floating();
        s.spacing.scroll.bar_width = 8.0;
    });
}

// ---------------------------------------------------------------- small helpers

fn hand(r: Response) -> Response {
    r.on_hover_cursor(egui::CursorIcon::PointingHand)
}

const AVATAR_COLORS: [Color32; 5] = [
    Color32::from_rgb(88, 101, 242),
    Color32::from_rgb(59, 165, 93),
    Color32::from_rgb(250, 168, 26),
    Color32::from_rgb(237, 66, 69),
    Color32::from_rgb(235, 69, 158),
];

fn avatar_color(name: &str) -> Color32 {
    let mut h: u32 = 2166136261;
    for b in name.bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    AVATAR_COLORS[(h as usize) % AVATAR_COLORS.len()]
}

/// Round avatar painted into `rect` (picture if there is one, otherwise a coloured disc with the initial).
pub fn avatar_in(ui: &mut Ui, rect: Rect, tex: Option<&egui::TextureHandle>, name: &str) {
    match tex {
        Some(t) => {
            ui.put(rect, egui::Image::new((t.id(), t.size_vec2())).fit_to_exact_size(rect.size()).rounding(rect.width() / 2.0));
        }
        None => {
            ui.painter().circle_filled(rect.center(), rect.width() / 2.0, avatar_color(name));
            let initial = name.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into());
            ui.painter().text(rect.center(), Align2::CENTER_CENTER, initial, bold_font(rect.width() * 0.46), Color32::WHITE);
        }
    }
}

/// Allocates a square and draws an avatar in it.
pub fn avatar(ui: &mut Ui, tex: Option<&egui::TextureHandle>, name: &str, size: f32) -> Rect {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    avatar_in(ui, rect, tex, name);
    rect
}

pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    a.lerp_to_gamma(b, t.clamp(0.0, 1.0))
}

/// Red count bubble, right edge at `right_center`.
fn count_badge(p: &egui::Painter, right_center: Pos2, n: usize) {
    let text = if n > 99 { "99+".to_string() } else { n.to_string() };
    let g = p.layout_no_wrap(text, bold_font(11.5), Color32::WHITE);
    let w = (g.size().x + 10.0).max(18.0);
    let r = Rect::from_min_size(pos2(right_center.x - w, right_center.y - 9.0), vec2(w, 18.0));
    p.rect_filled(r, 9.0, RED);
    p.galley(r.center() - g.size() / 2.0, g, Color32::WHITE);
}

// ---------------------------------------------------------------- icons (drawn, no font needed)

#[derive(Clone, Copy)]
pub enum Icon {
    Gear,
    Power,
    Speaker,
    Friends,
}

fn arc(c: Pos2, r: f32, from_deg: f32, to_deg: f32) -> Vec<Pos2> {
    (0..=14)
        .map(|i| {
            let a = (from_deg + (to_deg - from_deg) * i as f32 / 14.0).to_radians();
            pos2(c.x + r * a.cos(), c.y + r * a.sin())
        })
        .collect()
}

pub fn paint_icon(p: &egui::Painter, c: Pos2, icon: Icon, col: Color32) {
    match icon {
        Icon::Speaker => {
            p.rect_filled(Rect::from_min_max(pos2(c.x - 8.0, c.y - 3.5), pos2(c.x - 4.0, c.y + 3.5)), 0.5, col);
            p.add(Shape::convex_polygon(
                vec![pos2(c.x - 4.5, c.y - 3.5), pos2(c.x + 0.5, c.y - 7.5), pos2(c.x + 0.5, c.y + 7.5), pos2(c.x - 4.5, c.y + 3.5)],
                col,
                Stroke::NONE,
            ));
            p.add(Shape::line(arc(pos2(c.x + 0.5, c.y), 5.0, -50.0, 50.0), Stroke::new(1.8, col)));
            p.add(Shape::line(arc(pos2(c.x + 0.5, c.y), 8.5, -50.0, 50.0), Stroke::new(1.8, col)));
        }
        Icon::Gear => {
            p.circle_stroke(c, 5.2, Stroke::new(2.4, col));
            for i in 0..8 {
                let a = (i as f32 * 45.0).to_radians();
                let (d, o) = ((a.cos(), a.sin()), 5.2);
                p.line_segment([pos2(c.x + d.0 * o, c.y + d.1 * o), pos2(c.x + d.0 * 8.6, c.y + d.1 * 8.6)], Stroke::new(3.0, col));
            }
        }
        Icon::Power => {
            p.add(Shape::line(arc(c, 6.5, -60.0, 240.0), Stroke::new(2.2, col)));
            p.line_segment([pos2(c.x, c.y - 8.5), pos2(c.x, c.y - 0.5)], Stroke::new(2.2, col));
        }
        Icon::Friends => {
            p.circle_filled(pos2(c.x - 3.0, c.y - 3.5), 4.0, col);
            p.add(Shape::convex_polygon(arc(pos2(c.x - 3.0, c.y + 9.0), 8.0, 180.0, 360.0), col, Stroke::NONE));
            p.circle_filled(pos2(c.x + 6.5, c.y - 2.5), 3.2, col);
            p.add(Shape::convex_polygon(arc(pos2(c.x + 6.5, c.y + 8.0), 6.2, 200.0, 340.0), col, Stroke::NONE));
        }
    }
}

/// 32x32 flat icon button (settings, disconnect).
pub fn icon_button(ui: &mut Ui, icon: Icon) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(tk(32.0), tk(32.0)), Sense::click());
    let t = ui.ctx().animate_bool_with_time(resp.id.with("ib"), resp.hovered(), 0.12);
    if t > 0.01 {
        ui.painter().rect_filled(rect, 4.0, ROW_HOVER.gamma_multiply(t));
    }
    paint_icon(ui.painter(), rect.center(), icon, mix(MUTED, TEXT_HI, t));
    hand(resp)
}

/// Round "+" for the attach button.
pub fn plus_button(ui: &mut Ui) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(tk(26.0), tk(26.0)), Sense::click());
    let c = rect.center();
    let t = ui.ctx().animate_bool_with_time(resp.id.with("pb"), resp.hovered(), 0.12);
    ui.painter().circle_filled(c, 11.0 + 0.8 * t, mix(MUTED, TEXT, t));
    let s = Stroke::new(2.2, INPUT);
    ui.painter().line_segment([pos2(c.x - 5.0, c.y), pos2(c.x + 5.0, c.y)], s);
    ui.painter().line_segment([pos2(c.x, c.y - 5.0), pos2(c.x, c.y + 5.0)], s);
    hand(resp)
}

// ---------------------------------------------------------------- server rail

pub enum Rail<'a> {
    Home,
    Guild(&'a str),
    Add,
    Join,
}

fn initials(name: &str) -> String {
    let s: String = name.split_whitespace().filter_map(|w| w.chars().next()).take(3).flat_map(|c| c.to_uppercase()).collect();
    if s.is_empty() { "?".into() } else { s }
}

pub fn rail_separator(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 2.0), Sense::hover());
    ui.painter().rect_filled(Rect::from_center_size(rect.center(), vec2(32.0, 2.0)), 1.0, DIVIDER);
}

/// 48 px round server icon with the white "pill" on the left; turns into a rounded square when hovered or selected.
pub fn rail_button(ui: &mut Ui, kind: Rail, selected: bool, unread: bool, pings: usize) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 48.0), Sense::click());
    let hov = resp.hovered();
    let t = ui.ctx().animate_bool_with_time(resp.id.with("hover"), hov || selected, 0.12);
    let p = ui.painter();
    let icon_rect = Rect::from_center_size(rect.center(), vec2(48.0, 48.0));
    let accent = match kind {
        Rail::Add | Rail::Join => GREEN,
        _ => BLURPLE,
    };
    p.rect_filled(icon_rect, 24.0 - 8.0 * t, mix(CHAT, accent, t));
    let c = icon_rect.center();
    match kind {
        Rail::Home => {
            let w = Color32::WHITE;
            p.rect_filled(Rect::from_center_size(pos2(c.x, c.y - 1.5), vec2(24.0, 17.0)), 5.0, w);
            p.add(Shape::convex_polygon(vec![pos2(c.x - 7.0, c.y + 6.5), pos2(c.x - 1.0, c.y + 6.5), pos2(c.x - 7.0, c.y + 12.5)], w, Stroke::NONE));
        }
        Rail::Guild(name) => {
            let s = initials(name);
            let size = if s.chars().count() > 2 { 14.0 } else { 17.0 };
            p.text(c, Align2::CENTER_CENTER, s, bold_font(size), mix(TEXT, Color32::WHITE, t));
        }
        Rail::Add => {
            p.text(c, Align2::CENTER_CENTER, "+", FontId::proportional(30.0), mix(GREEN, Color32::WHITE, t));
        }
        Rail::Join => {
            p.text(c, Align2::CENTER_CENTER, "Join", bold_font(13.0), mix(GREEN, Color32::WHITE, t));
        }
    }
    // white pill
    let target_h = if selected { 40.0 } else if hov { 20.0 } else if unread { 8.0 } else { 0.0 };
    let h = ui.ctx().animate_value_with_time(resp.id.with("pill"), target_h, 0.12);
    if h > 0.5 {
        let r = Rect::from_center_size(pos2(rect.left() + 2.0, rect.center().y), vec2(4.0, h));
        ui.painter().rect_filled(r, Rounding { nw: 0.0, sw: 0.0, ne: 4.0, se: 4.0 }, Color32::WHITE);
    }
    if pings > 0 {
        let b = pos2(icon_rect.right() + 3.0, icon_rect.bottom() - 9.0);
        ui.painter().circle_filled(pos2(b.x - 9.0, b.y), 12.0, RAIL);
        count_badge(ui.painter(), b, pings);
    }
    hand(resp)
}

// ---------------------------------------------------------------- sidebar

/// Server / "Direct Messages" title bar (48 px, thin shadow below).
pub fn sidebar_header(ui: &mut Ui, title: &str) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 48.0), Sense::hover());
    let p = ui.painter().with_clip_rect(rect.shrink2(vec2(16.0, 0.0)));
    p.text(pos2(rect.left() + 16.0, rect.center().y), Align2::LEFT_CENTER, title, bold_font(15.5), TEXT_HI);
    ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0, Color32::from_black_alpha(70)));
}

/// "TEXT CHANNELS" style label; returns true when the "+" at its right was clicked.
pub fn category(ui: &mut Ui, title: &str, with_add: bool) -> bool {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::hover());
    ui.painter().text(pos2(rect.left() + 16.0, rect.center().y + 3.0), Align2::LEFT_CENTER, title, bold_font(11.5), MUTED);
    if !with_add {
        return false;
    }
    let r = Rect::from_center_size(pos2(rect.right() - 20.0, rect.center().y + 3.0), vec2(20.0, 20.0));
    let resp = ui.interact(r, ui.id().with(title).with("add"), Sense::click());
    let col = if resp.hovered() { TEXT_HI } else { MUTED };
    let c = r.center();
    ui.painter().line_segment([pos2(c.x - 5.0, c.y), pos2(c.x + 5.0, c.y)], Stroke::new(1.8, col));
    ui.painter().line_segment([pos2(c.x, c.y - 5.0), pos2(c.x, c.y + 5.0)], Stroke::new(1.8, col));
    hand(resp).on_hover_text("Create channel").clicked()
}

/// Background + colours of a sidebar row. Returns (clipped painter, row rect, response, text colour).
fn row_base(ui: &mut Ui, height: f32, selected: bool, unread: bool, default_text: Color32) -> (egui::Painter, Rect, Response, Color32) {
    let (outer, resp) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    let rect = outer.shrink2(vec2(8.0, 0.0));
    // hover / selection fade in and out instead of switching
    let ctx = ui.ctx().clone();
    let ht = ctx.animate_bool_with_time(resp.id.with("rh"), resp.hovered() && !selected, 0.10);
    let st = ctx.animate_bool_with_time(resp.id.with("rs"), selected, 0.16);
    let ut = ctx.animate_bool_with_time(resp.id.with("ru"), selected || unread, 0.16);
    if ht > 0.01 {
        ui.painter().rect_filled(rect, 4.0, ROW_HOVER.gamma_multiply(ht));
    }
    if st > 0.01 {
        ui.painter().rect_filled(rect, 4.0, ROW_SEL.gamma_multiply(st));
    }
    let col = mix(mix(default_text, TEXT, ht), TEXT_HI, ut);
    let bar = ctx.animate_value_with_time(resp.id.with("rb"), if unread && !selected { 8.0 } else { 0.0 }, 0.14);
    if bar > 0.3 {
        ui.painter().rect_filled(Rect::from_center_size(pos2(outer.left() + 2.0, outer.center().y), vec2(4.0, bar)), Rounding { nw: 0.0, sw: 0.0, ne: 4.0, se: 4.0 }, Color32::WHITE);
    }
    (ui.painter().with_clip_rect(rect), rect, resp, col)
}

/// Channel / "Friends" row: icon, name, red count when somebody pinged you.
pub fn nav_row(ui: &mut Ui, icon: Option<Icon>, label: &str, selected: bool, unread: bool, pings: usize) -> Response {
    let (p, rect, resp, col) = row_base(ui, tk(34.0), selected, unread, DIM);
    let c = pos2(rect.left() + 20.0, rect.center().y);
    match icon {
        Some(i) => paint_icon(&p, c, i, col),
        None => {
            p.text(c, Align2::CENTER_CENTER, "#", FontId::proportional(21.0), col);
        }
    }
    let right = if pings > 0 { rect.right() - 36.0 } else { rect.right() - 8.0 };
    let name_p = p.with_clip_rect(Rect::from_min_max(rect.min, pos2(right, rect.max.y)));
    name_p.text(pos2(rect.left() + 38.0, rect.center().y), Align2::LEFT_CENTER, label, if unread || selected { bold_font(15.0) } else { FontId::proportional(15.0) }, col);
    if pings > 0 {
        count_badge(&p, pos2(rect.right() - 8.0, rect.center().y), pings);
    }
    hand(resp)
}

/// Voice channel row (speaker icon).
pub fn voice_row(ui: &mut Ui, label: &str, joined: bool) -> Response {
    let (p, rect, resp, col) = row_base(ui, 34.0, false, false, DIM);
    let col = if joined { GREEN } else { col };
    paint_icon(&p, pos2(rect.left() + 20.0, rect.center().y), Icon::Speaker, col);
    p.text(pos2(rect.left() + 38.0, rect.center().y), Align2::LEFT_CENTER, label, FontId::proportional(15.0), col);
    hand(resp)
}

/// Somebody sitting in a voice channel (shown under it). Green ring while speaking.
pub fn voice_member(ui: &mut Ui, tex: Option<&egui::TextureHandle>, name: &str, muted: bool, speaking: bool) {
    let (outer, resp) = ui.allocate_exact_size(vec2(ui.available_width(), tk(30.0)), Sense::hover());
    let rect = outer.shrink2(vec2(8.0, 0.0));
    let a = Rect::from_center_size(pos2(rect.left() + 34.0, rect.center().y), vec2(24.0, 24.0));
    avatar_in(ui, a, tex, name);
    // green ring grows in and out, with a faint pulse while talking
    let sp = ui.ctx().animate_bool_with_time(resp.id.with("sp"), speaking, 0.15);
    if sp > 0.01 {
        let pulse = if speaking { ((ui.input(|i| i.time) * 7.0).sin() as f32 * 0.5 + 0.5) * 1.2 } else { 0.0 };
        ui.painter().circle_stroke(a.center(), 12.5 + 1.5 * sp + pulse, Stroke::new(2.0, GREEN.gamma_multiply(sp)));
        if speaking {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(33));
        }
    }
    let p = ui.painter().with_clip_rect(rect);
    let col = mix(MUTED, TEXT_HI, sp);
    p.text(pos2(a.right() + 10.0, rect.center().y), Align2::LEFT_CENTER, name, FontId::proportional(14.0), col);
    if muted {
        p.text(pos2(rect.right() - 8.0, rect.center().y), Align2::RIGHT_CENTER, "muted", FontId::proportional(11.5), DIM);
    }
}

/// Direct-message row: avatar, name, "in call".
pub fn dm_row(ui: &mut Ui, tex: Option<&egui::TextureHandle>, name: &str, selected: bool, unread: bool, pings: usize, in_call: bool) -> Response {
    let (p, rect, resp, col) = row_base(ui, tk(42.0), selected, unread, MUTED);
    let a = Rect::from_center_size(pos2(rect.left() + 22.0, rect.center().y), vec2(32.0, 32.0));
    avatar_in(ui, a, tex, name);
    let right = if pings > 0 { rect.right() - 36.0 } else { rect.right() - 8.0 };
    let np = p.with_clip_rect(Rect::from_min_max(rect.min, pos2(right, rect.max.y)));
    let y = if in_call { rect.center().y - 7.0 } else { rect.center().y };
    np.text(pos2(a.right() + 12.0, y), Align2::LEFT_CENTER, name, if unread || selected { bold_font(15.0) } else { FontId::proportional(15.0) }, col);
    if in_call {
        np.text(pos2(a.right() + 12.0, rect.center().y + 9.0), Align2::LEFT_CENTER, "In a call", FontId::proportional(11.5), GREEN);
    }
    if pings > 0 {
        count_badge(&p, pos2(rect.right() - 8.0, rect.center().y), pings);
    }
    hand(resp)
}

// ---------------------------------------------------------------- buttons, fields, labels

#[derive(Clone, Copy, PartialEq)]
pub enum Btn {
    Primary,
    Success,
    Danger,
    Secondary,
}

pub fn button(ui: &mut Ui, text: &str, kind: Btn) -> Response {
    button_ex(ui, text, kind, 14.0, vec2(16.0, 8.0), 0.0)
}

pub fn button_small(ui: &mut Ui, text: &str, kind: Btn) -> Response {
    button_ex(ui, text, kind, 12.5, vec2(10.0, 4.5), 0.0)
}

/// Flat coloured button with a hover colour; `min_w` > 0 makes it at least that wide.
pub fn button_ex(ui: &mut Ui, text: &str, kind: Btn, font: f32, pad: egui::Vec2, min_w: f32) -> Response {
    let g = ui.painter().layout_no_wrap(text.to_string(), bold_font(font), Color32::WHITE);
    let pad = if touch() { vec2(pad.x * 1.15, pad.y + 5.0) } else { pad };
    let size = vec2((g.size().x + pad.x * 2.0).max(min_w), g.size().y + pad.y * 2.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let (base, hover) = match kind {
        Btn::Primary => (BLURPLE, BLURPLE_HOVER),
        Btn::Success => (GREEN, GREEN_HOVER),
        Btn::Danger => (RED, RED_HOVER),
        Btn::Secondary => (GREY_BTN, GREY_BTN_HOVER),
    };
    let bt = ui.ctx().animate_bool_with_time(resp.id.with("btn"), resp.is_pointer_button_down_on() || resp.hovered(), 0.12);
    let mut fill = mix(base, hover, bt);
    let mut txt = Color32::WHITE;
    if !ui.is_enabled() {
        fill = fill.gamma_multiply(0.5);
        txt = txt.gamma_multiply(0.6);
    }
    ui.painter().rect_filled(rect, 4.0, fill);
    ui.painter().galley(rect.center() - g.size() / 2.0, g, txt);
    hand(resp)
}

/// Text that behaves like a link ("Register", "Cancel").
pub fn link(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let g = ui.painter().layout_no_wrap(text.to_string(), FontId::proportional(14.0), color);
    let (rect, resp) = ui.allocate_exact_size(g.size() + vec2(4.0, 4.0), Sense::click());
    let size = g.size();
    ui.painter().galley(rect.center() - size / 2.0, g, color);
    if resp.hovered() {
        ui.painter().hline(rect.center().x - size.x / 2.0..=rect.center().x + size.x / 2.0, rect.center().y + size.y / 2.0, Stroke::new(1.0, color));
    }
    hand(resp)
}

/// Tab in the Friends header.
pub fn tab(ui: &mut Ui, text: &str, selected: bool, green: bool) -> Response {
    let g = ui.painter().layout_no_wrap(text.to_string(), bold_font(14.0), Color32::WHITE);
    let (rect, resp) = ui.allocate_exact_size(g.size() + vec2(16.0, tk(10.0) + if touch() { 4.0 } else { 0.0 }), Sense::click());
    let (fill, txt) = if green {
        (if selected { None } else { Some(if resp.hovered() { GREEN_HOVER } else { GREEN }) }, if selected { GREEN } else { Color32::WHITE })
    } else if selected {
        (Some(ROW_SEL), TEXT_HI)
    } else if resp.hovered() {
        (Some(ROW_HOVER), TEXT)
    } else {
        (None, MUTED)
    };
    if let Some(f) = fill {
        ui.painter().rect_filled(rect, 4.0, f);
    }
    ui.painter().galley(rect.center() - g.size() / 2.0, g, txt);
    hand(resp)
}

/// Small upper-case caption above a field.
pub fn caption(ui: &mut Ui, text: &str) {
    ui.label(bold(text.to_uppercase(), 12.0).color(LABEL));
}

/// Dark rounded text field with a blurple outline while focused.
pub fn field(ui: &mut Ui, text: &mut String, hint: &str, password: bool, width: f32) -> Response {
    let mut f = egui::Frame::none().fill(FIELD).rounding(4.0).inner_margin(Margin::symmetric(10.0, tk(10.0))).begin(ui);
    let r = f.content_ui.add(
        egui::TextEdit::singleline(text)
            .frame(false)
            .margin(Margin::ZERO)
            .password(password)
            .hint_text(RichText::new(hint).color(DIM))
            .desired_width(width - 20.0),
    );
    f.frame.stroke = if r.has_focus() { Stroke::new(1.5, BLURPLE) } else { Stroke::NONE };
    f.end(ui);
    r
}

/// A message-sized banner (notices, errors).
pub fn banner(ui: &mut Ui, text: &str, color: Color32) -> Response {
    egui::Frame::none()
        .fill(color.gamma_multiply(0.16))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.6)))
        .rounding(6.0)
        .inner_margin(Margin::symmetric(12.0, 8.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).color(TEXT_HI));
        })
        .response
}

/// Centered date between messages of different days.
pub fn day_divider(ui: &mut Ui, text: &str) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::hover());
    let g = ui.painter().layout_no_wrap(text.to_string(), bold_font(12.0), MUTED);
    let y = rect.center().y;
    let (x0, x1) = (rect.left() + 16.0, rect.right() - 16.0);
    let w = g.size().x + 16.0;
    let mid = rect.center().x;
    let s = Stroke::new(1.0, DIVIDER);
    ui.painter().line_segment([pos2(x0, y), pos2(mid - w / 2.0, y)], s);
    ui.painter().line_segment([pos2(mid + w / 2.0, y), pos2(x1, y)], s);
    ui.painter().galley(pos2(mid - g.size().x / 2.0, y - g.size().y / 2.0), g, MUTED);
}

/// The "x is typing" line under the message box. `e` is the eased visibility (0 hidden, 1 shown): the line rises
/// ~10 px into place while it fades in, and the three dots do a travelling wave.
pub fn typing_strip(ui: &mut Ui, label: &str, e: f32, time: f64) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 20.0), Sense::hover());
    if e <= 0.01 || label.is_empty() {
        return;
    }
    let lift = (1.0 - e) * 10.0;
    let y = rect.center().y + lift;
    let x = rect.left() + 6.0;
    let p = ui.painter();
    for i in 0..3 {
        let phase = time as f32 * 5.2 - i as f32 * 0.9;
        let w = phase.sin() * 0.5 + 0.5; // 0..1
        let c = pos2(x + 4.0 + i as f32 * 8.5, y - 2.2 * w);
        p.circle_filled(c, 2.5 + 0.6 * w, mix(DIM, TEXT, w).gamma_multiply(e));
    }
    let txt = p.layout_no_wrap(label.to_string(), bold_font(12.5), LABEL.gamma_multiply(e));
    let tx = x + 32.0;
    p.galley(pos2(tx, y - txt.size().y / 2.0), txt, LABEL.gamma_multiply(e));
    // the ellipsis breathes next to the text
    let w = ((time as f32 * 2.4).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
    let g2 = p.layout_no_wrap("...".to_string(), FontId::proportional(12.5), MUTED.gamma_multiply(e * (0.45 + 0.55 * w)));
    let tw = ui.painter().layout_no_wrap(label.to_string(), bold_font(12.5), LABEL).size().x;
    ui.painter().galley(pos2(tx + tw + 1.0, y - g2.size().y / 2.0), g2, MUTED);
}

/// Chevron "back" button for the phone layout (chat -> list of channels).
pub fn back_button(ui: &mut Ui) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::click());
    let t = ui.ctx().animate_bool_with_time(resp.id.with("bk"), resp.hovered() || resp.is_pointer_button_down_on(), 0.1);
    if t > 0.01 {
        ui.painter().circle_filled(rect.center(), 18.0, ROW_HOVER.gamma_multiply(t));
    }
    let c = rect.center();
    let col = mix(MUTED, TEXT_HI, t.max(0.6));
    ui.painter().add(egui::Shape::line(vec![pos2(c.x + 3.5, c.y - 8.0), pos2(c.x - 4.5, c.y), pos2(c.x + 3.5, c.y + 8.0)], Stroke::new(2.4, col)));
    resp
}

/// Round "send" button (paper-plane arrow) next to the message box on phones.
pub fn send_button(ui: &mut Ui, active: bool) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(38.0, 38.0), Sense::click());
    let t = ui.ctx().animate_bool_with_time(resp.id.with("sd"), active, 0.15);
    let fill = mix(GREY_BTN, if resp.is_pointer_button_down_on() { BLURPLE_HOVER } else { BLURPLE }, t);
    ui.painter().circle_filled(rect.center(), 18.0 + 0.8 * t, fill);
    let c = rect.center();
    let col = mix(MUTED, Color32::WHITE, t);
    ui.painter().add(egui::Shape::convex_polygon(vec![pos2(c.x - 7.0, c.y - 8.0), pos2(c.x + 9.0, c.y), pos2(c.x - 7.0, c.y + 8.0), pos2(c.x - 4.0, c.y)], col, Stroke::NONE));
    resp
}
