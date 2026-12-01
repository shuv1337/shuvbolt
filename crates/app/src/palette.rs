//! ⌘K: what you can do with the selected item, then everywhere, over the
//! page. ↑↓ move, ↵ runs, Esc or ⌘K again closes. The quick panel's has only
//! what it can do: copy, open and go to Shuvbolt.

pub mod tags;

use rune::{Color, El, Key, KeyEvent, Tx, col, el, row, text};
use rune_kit::{Keybind, Kit};

use crate::keys::{Bind, cap, is_letter, is_question, is_shortcuts_chord, plain, step, unmodified};
use crate::model::{App, VaultPane, copy_label, has_code, is_secret};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Copy,
    Username,
    Code,
    Show,
    Open,
    Favorite,
    Edit,
    Delete,
    FilterTag,
    New,
    Security,
    Import,
    Trash,
    Settings,
    Shortcuts,
    Lock,
    /// The quick panel's way to the main window.
    Window,
}

impl Action {
    pub fn key(self) -> &'static str {
        match self {
            Action::Copy => "copy",
            Action::Username => "username",
            Action::Code => "code",
            Action::Show => "show",
            Action::Open => "open",
            Action::Favorite => "favorite",
            Action::Edit => "edit",
            Action::Delete => "delete",
            Action::FilterTag => "filter-tag",
            Action::New => "new",
            Action::Security => "security",
            Action::Import => "import",
            Action::Trash => "trash",
            Action::Settings => "settings",
            Action::Shortcuts => "shortcuts",
            Action::Lock => "lock",
            Action::Window => "window",
        }
    }

    fn keys(self) -> Vec<String> {
        let binding = match self {
            Action::Favorite => Bind::Favorite,
            Action::Edit => Bind::Edit,
            Action::Delete => Bind::Delete,
            Action::New => Bind::New,
            Action::Security => Bind::Security,
            Action::Import => Bind::Import,
            Action::Trash => Bind::Trash,
            Action::Settings => Bind::Settings,
            Action::Shortcuts => Bind::Shortcuts,
            Action::Lock => Bind::Lock,
            other => {
                let caps: &[&str] = match other {
                    Action::Copy => &[cap("Enter")],
                    Action::Username => &[cap("Shift"), cap("Enter")],
                    Action::Code => &[cap("Alt"), cap("Enter")],
                    Action::Open => &["O"],
                    _ => &[],
                };
                return caps.iter().map(|s| (*s).to_owned()).collect();
            }
        };
        binding.keycaps()
    }
}

/// The selected item's first secret, which Show shows.
fn secret(s: &App) -> Option<(String, bool)> {
    let f = s
        .shown_fields()
        .into_iter()
        .find(|f| is_secret(&f.kind) && f.kind != "otp")?;
    let shown = s.revealed.iter().any(|r| r == &f.name);
    Some((f.name.clone(), shown))
}

/// What ⌘K offers now, in order: the item's, then the window's.
pub fn actions(s: &App) -> Vec<Action> {
    let mut list = Vec::new();
    let item = s.selected_item();
    if item.is_some() {
        if s.enter_hint().is_some() {
            list.push(Action::Copy);
        }
        if s.has_username() {
            list.push(Action::Username);
        }
        if has_code(s) {
            list.push(Action::Code);
        }
        if s.panel.is_none() && secret(s).is_some() {
            list.push(Action::Show);
        }
        if s.site().is_some() {
            list.push(Action::Open);
        }
    }
    if s.panel.is_some() {
        list.push(Action::Window);
        return list;
    }
    // Favorite, Edit and Delete act on the item page only: another pane has
    // the item's place, so offering them there would be a promise it breaks.
    let on_item = s.pane == VaultPane::Item;
    if item.is_some() && on_item {
        list.push(Action::Favorite);
    }
    if item.is_some_and(|i| crate::edit::editable(&i.kind)) && s.detail.is_some() && on_item {
        list.push(Action::Edit);
    }
    if s.items.iter().any(|i| !i.tags.is_empty()) {
        list.push(Action::FilterTag);
    }
    list.extend([
        Action::New,
        Action::Security,
        Action::Import,
        Action::Trash,
        Action::Settings,
        Action::Shortcuts,
        Action::Lock,
    ]);
    if item.is_some() && on_item {
        list.push(Action::Delete);
    }
    list
}

/// What a row says.
pub fn label(s: &App, a: Action) -> String {
    match a {
        Action::Copy => s
            .selected_item()
            .map_or("Copy", |i| copy_label(&i.kind))
            .to_owned(),
        Action::Username => "Copy username".into(),
        Action::Code => "Copy one-time code".into(),
        Action::Show => match secret(s) {
            Some((name, shown)) => {
                let noun = crate::model::field_words(&name);
                format!("{} {noun}", if shown { "Hide" } else { "Show" })
            }
            None => "Show".into(),
        },
        Action::Open => match s.site() {
            Some(url) => {
                let host = url.split("://").nth(1).unwrap_or(&url);
                format!("Open {}", host.trim_end_matches('/'))
            }
            None => "Open website".into(),
        },
        Action::Favorite => {
            if s.selected_item().is_some_and(|i| i.favorite) {
                "Unfavorite".into()
            } else {
                "Favorite".into()
            }
        }
        Action::Edit => "Edit".into(),
        Action::Delete => "Delete…".into(),
        Action::FilterTag => "Filter by tag…".into(),
        Action::New => "New item".into(),
        Action::Security => match s.health.risk_count() {
            0 => "Security".into(),
            1 => "Security (1 risk)".into(),
            n => format!("Security ({n} risks)"),
        },
        Action::Import => "Import passwords…".into(),
        Action::Trash => "Recently deleted".into(),
        Action::Settings => "Settings".into(),
        Action::Shortcuts => "Keyboard shortcuts".into(),
        Action::Lock => "Lock".into(),
        Action::Window => "Open Shuvbolt".into(),
    }
}

impl App {
    pub fn open_palette(&mut self) {
        if actions(self).is_empty() {
            return;
        }
        self.nav.palette = Some(0);
        self.nav.palette_tags = false;
        self.nav.sheet = false;
        self.tag_filter.clear();
        self.tag_filter.focused = false;
    }

    pub fn close_palette(&mut self) {
        self.nav.palette = None;
        self.nav.palette_tags = false;
        self.tag_filter.clear();
        self.tag_filter.focused = false;
    }

    /// Keys while ⌘K's actions are open; they take every key.
    pub(crate) fn palette_key(&mut self, ev: &KeyEvent, tx: &mut Tx) {
        let list = actions(self);
        let last = list.len().saturating_sub(1);
        let at = self.nav.palette.unwrap_or(0).min(last);
        if ev.key == Key::Escape || Bind::Actions.matches(ev) {
            self.close_palette();
        } else if Bind::Lock.matches(ev) {
            self.close_palette();
            self.lock();
        } else if let Some(by) = step(ev, true) {
            self.nav.palette = Some((at as isize + by).clamp(0, last as isize) as usize);
            if let Some(action) = list.get(self.nav.palette.unwrap_or(0)) {
                tx.scroll_into_view(format!("action-{}", action.key()));
            }
        } else if ev.key == Key::Enter && plain(ev) {
            if let Some(&a) = list.get(at) {
                self.run(a, tx);
            }
        } else if let Some(a) = shortcut_action(ev).filter(|a| list.contains(a)) {
            self.run(a, tx);
        }
    }

    /// Runs an action and closes the palette (or opens `Filter by tag…`).
    pub fn run(&mut self, a: Action, tx: &mut Tx) {
        if a == Action::FilterTag {
            self.open_tag_palette();
            return;
        }
        self.close_palette();
        match a {
            Action::Copy => self.copy_selected(self.primary_field(), tx),
            Action::Username => self.copy_selected("username", tx),
            Action::Code => self.copy_selected("otp", tx),
            Action::Show => {
                if let Some((name, _)) = secret(self) {
                    self.toggle_reveal(&name);
                }
            }
            Action::Open => self.open_site(tx),
            Action::Favorite => self.toggle_favorite(tx),
            Action::Edit => self.edit_selected(),
            Action::Delete => self.ask_delete(),
            Action::FilterTag => {}
            Action::New => {
                self.close_security();
                self.new_item();
            }
            Action::Security => self.open_security(),
            Action::Import => {
                self.close_security();
                self.show_import();
            }
            Action::Trash => self.open_trash(),
            Action::Settings => self.open_settings(),
            Action::Shortcuts => self.toggle_shortcuts(),
            Action::Lock => self.lock(),
            Action::Window => self.open_main(tx),
        }
    }
}

fn shortcut_action(ev: &KeyEvent) -> Option<Action> {
    if crate::keys::is_trash_shortcut(ev) {
        return Some(Action::Trash);
    }
    match &ev.key {
        Key::Enter if unmodified(ev) => match (ev.mods.shift, ev.mods.alt) {
            (true, false) => Some(Action::Username),
            (false, true) => Some(Action::Code),
            _ => None,
        },
        _ if Bind::Delete.matches(ev) => Some(Action::Delete),
        _ if Bind::Open.matches(ev) || is_letter(ev, "o") => Some(Action::Open),
        _ if Bind::Favorite.matches(ev) => Some(Action::Favorite),
        _ if Bind::Edit.matches(ev) => Some(Action::Edit),
        _ if Bind::New.matches(ev) => Some(Action::New),
        _ if crate::health::is_shortcut(ev) => Some(Action::Security),
        _ if crate::import::is_shortcut(ev) => Some(Action::Import),
        _ if Bind::Settings.matches(ev) => Some(Action::Settings),
        _ if is_question(ev) || is_shortcuts_chord(ev) => Some(Action::Shortcuts),
        _ if Bind::Lock.matches(ev) => Some(Action::Lock),
        _ => None,
    }
}

/// The card, over whatever has the window.
pub fn view(s: &App, k: &Kit) -> Option<El> {
    let at = s.nav.palette?;
    if s.nav.palette_tags {
        return Some(tags::view(s, k));
    }
    let list = actions(s);
    let first_window = list
        .iter()
        .position(|a| matches!(a, Action::FilterTag | Action::New));
    let item = s.selected_item().map(|i| i.label.clone());
    let mut rows = col().key("actions-rows").w_full().gap(1.0).px(6.0).pb(6.0);
    for (i, a) in list.iter().enumerate() {
        // The window's actions stand apart from the item's.
        let apart = i > 0 && Some(i) == first_window;
        if apart {
            rows = rows.child(
                el().key("actions-rule")
                    .w_full()
                    .h(0.5)
                    .my(4.0)
                    .fill(k.c.border_weak),
            );
        }
        let ink = if *a == Action::Delete {
            k.c.danger.fg
        } else {
            k.c.text_base
        };
        let action = *a;
        let caps = a.keys();
        rows = rows.child(
            row()
                .key(format!("action-{}", a.key()))
                .role("menuitem")
                .label(label(s, *a))
                .w_full()
                .h(32.0)
                .px(10.0)
                .gap(12.0)
                .radius(6.0)
                .continuous_corners()
                .center_y()
                .fill(if i == at {
                    k.c.layer_03
                } else {
                    Color::TRANSPARENT
                })
                .on_press_tx(move |s: &mut App, tx| s.run(action, tx))
                .child(
                    text(label(s, *a))
                        .font(k.ty.ui)
                        .color(ink)
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .truncate(),
                )
                .children((!caps.is_empty()).then(|| Keybind::new(&caps).build(k))),
        );
    }
    let card = col()
        .key("actions")
        .role("menu")
        .label("Actions")
        .w(if cfg!(target_os = "macos") {
            300.0
        } else {
            340.0
        })
        .shrink()
        .min_h(0.0)
        .radius(12.0)
        .continuous_corners()
        .fill(k.c.surface_raised)
        .border(0.5, k.c.border_weak)
        .child(
            row()
                .key("actions-head")
                .w_full()
                .h(38.0)
                .px(16.0)
                .center_y()
                .child(
                    text(item.unwrap_or_else(|| "Shuvbolt".into()))
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted)
                        .truncate(),
                ),
        )
        .child(
            crate::view::scroll_col("actions-scroll")
                .scroll_edge_fade(32.0)
                .shrink()
                .min_h(0.0)
                .w_full()
                .child(rows),
        );
    Some(k.elevate(card, &k.elevation.overlay))
}
