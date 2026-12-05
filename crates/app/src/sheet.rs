//! ?: every shortcut, in a card over the page. Esc, ↵ or ? again close it.
//! Settings opens it from its Keyboard row.

use rune::{El, col, row, text};
use rune_kit::{Keybind, Kit};

use crate::keys::{Bind, cap};
use crate::model::App;
use crate::view::scroll_col;

/// Two columns of what each key does and its keycaps. The Quick panel row
/// shows the shortcut as it's set now, not the default.
pub fn columns(s: &App, k: &Kit) -> El {
    let mut jump = Bind::Jump(1).keycaps();
    if let Some(key) = jump.last_mut() {
        *key = "1–9".into();
    }
    let quick_panel = s
        .hotkey
        .shortcut
        .as_ref()
        .map_or_else(|| vec!["Off".into()], rune::Shortcut::keycaps);
    let find = section(
        k,
        "Find & move",
        [
            binding(k, "Search", Bind::Search),
            hint(k, "Move (or J / K)", &["↑", "↓"]),
            line(k, "Jump to an item", Keybind::new(&jump).build(k)),
            hint(k, "Focus item fields", &[cap("Tab")]),
            binding(k, "Toggle sidebar", Bind::Sidebar),
        ],
    );
    let copy = section(
        k,
        "Copy",
        [
            hint(k, "Copy primary field", &[cap("Enter")]),
            hint(k, "Copy username", &[cap("Shift"), cap("Enter")]),
            hint(k, "Copy one-time code", &[cap("Alt"), cap("Enter")]),
        ],
    );
    let items = section(
        k,
        "Items",
        [
            binding(k, "Actions", Bind::Actions),
            binding(k, "New item", Bind::New),
            binding(k, "Edit item", Bind::Edit),
            binding(k, "Favorite", Bind::Favorite),
            binding(k, "Delete item", Bind::Delete),
            binding(k, "Restore deleted item", Bind::Restore),
            binding(k, "Open website", Bind::Open),
            hint(k, "Show focused secret", &["Space"]),
        ],
    );
    let editing = section(
        k,
        "While editing",
        [
            line(
                k,
                "Save",
                alternatives(k, &Bind::Save.keycaps(), &Bind::SaveEnter.keycaps()),
            ),
            binding(k, "Pick an item type", Bind::Types),
            binding(k, "Next type", Bind::KindNext),
            binding(k, "Previous type", Bind::KindPrev),
            binding(k, "Copy secret field", Bind::CopySecret),
            binding(k, "Copy current password", Bind::FixCopy),
            hint(k, "Cancel", &[cap("Esc")]),
        ],
    );
    let app = section(
        k,
        "App",
        [
            binding(k, "Recently deleted", Bind::Trash),
            binding(k, "Security", Bind::Security),
            binding(k, "Import passwords", Bind::Import),
            binding(k, "Settings", Bind::Settings),
            binding(k, "Close the window", Bind::Close),
            binding(k, "Lock", Bind::Lock),
            line(k, "Quick panel", Keybind::new(&quick_panel).build(k)),
            line(
                k,
                "Keyboard shortcuts",
                alternatives(k, &["?"], &Bind::Shortcuts.keycaps()),
            ),
        ],
    )
    .children(s.shortcut_fallback.then(|| {
        text("Quick panel shortcut works inside Shuvbolt only.")
            .key("shortcut-fallback")
            .font(k.ty.small)
            .color(k.c.text_faint)
            .w_full()
            .wrap()
    }));
    let column = |key: &str| col().key(key).gap(10.0).w(210.0).grow(1.0).min_w(0.0);
    row()
        .key("shortcuts")
        .w_full()
        .gap(28.0)
        .flex_wrap()
        .items_start()
        .child(
            column("find-copy-editing")
                .child(find)
                .child(copy)
                .child(editing),
        )
        .child(column("items-and-app").child(items).child(app))
}

fn section<const N: usize>(k: &Kit, title: &str, rows: [El; N]) -> El {
    col()
        .w_full()
        .gap(4.0)
        .child(
            text(title.to_owned())
                .font(k.ty.small_medium)
                .color(k.c.text_faint),
        )
        .children(rows)
}

fn binding(k: &Kit, label: &str, bind: Bind) -> El {
    line(k, label, Keybind::new(&bind.keycaps()).build(k))
}

fn hint(k: &Kit, label: &str, caps: &[&str]) -> El {
    line(k, label, Keybind::new(caps).build(k))
}

fn line(k: &Kit, label: &str, caps: El) -> El {
    row()
        .key(format!("shortcut-{label}"))
        .w_full()
        .gap(10.0)
        .center_y()
        .child(
            text(label.to_owned())
                .font(k.ty.text_small)
                .color(k.c.text_muted)
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .truncate(),
        )
        .child(caps)
}

fn alternatives<S: AsRef<str>>(k: &Kit, first: &[S], second: &[String]) -> El {
    row()
        .gap(4.0)
        .center_y()
        .child(Keybind::new(first).build(k))
        .child(text("/").font(k.ty.small).color(k.c.text_faint))
        .child(Keybind::new(second).build(k))
}

pub fn view(s: &App, k: &Kit, [w, h]: [f32; 2]) -> Option<El> {
    if !s.nav.sheet {
        return None;
    }
    let width: f32 = if cfg!(target_os = "macos") {
        540.0
    } else {
        600.0
    };
    let card = col()
        .key("sheet")
        .role("dialog")
        .label("Keyboard shortcuts")
        .w(width.min(w - 48.0))
        .max_h(h - 48.0)
        .shrink()
        .padding(16.0)
        .gap(12.0)
        .radius(12.0)
        .continuous_corners()
        .fill(k.c.surface_raised)
        .border(0.5, k.c.border_weak)
        .child(
            row()
                .key("sheet-head")
                .w_full()
                .center_y()
                .child(
                    text("Keyboard shortcuts")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_strong)
                        .grow(1.0),
                )
                .child(alternatives(k, &[cap("Esc")], &Bind::Shortcuts.keycaps())),
        )
        .child(
            scroll_col("sheet-scroll")
                .scroll_edge_fade(28.0)
                .shrink()
                .min_h(0.0)
                .w_full()
                .child(columns(s, k)),
        );
    Some(k.elevate(card, &k.elevation.overlay))
}
