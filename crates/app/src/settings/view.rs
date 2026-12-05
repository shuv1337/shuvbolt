//! Settings' page: titled cards of rows over the page's own hint bar. The
//! title, each card's heading and every row's words start on one line down
//! the page; the cards hang outward from it by the rows' padding.

use deadbolt_proto::daemon::UnlockMethod;
use rune::{Color, El, TextStyle, Transition, col, el, row, spacer, text};
use rune_kit::{Keybind, Kit, SegmentedControl, Select, SelectAppearance, Switch};

use super::{Row, picked, picks};
use crate::appearance::Theme;
use crate::keys::{Bind, cap};
use crate::model::App;
use crate::view::theme::{PAGE_W, TITLE, card, card_rule};
use crate::view::{LIST_EDGE, device_name, hint, scroll_col};

/// A row's padding either side, and how far the cards hang out from the
/// page's text.
const ROW_PX: f32 = 14.0;
/// Every choice's field, so they share an edge down the page.
const SELECT_W: f32 = 168.0;
/// What a row does, under its label.
const ABOUT: TextStyle = TextStyle::new(12.0, 440.0).lh(16.0);

pub fn page(s: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let p = Paint {
        s,
        k,
        keyed: s.keyed_row(),
    };
    let shown = super::rows(s);
    let method = s.unlock_method();

    let mut locking = Vec::new();
    if shown.contains(&Row::QuickUnlock) {
        let about = match method {
            UnlockMethod::Passphrase => "Always asks for your passphrase.",
            UnlockMethod::TouchId => super::approval(s).description(),
            // The one line here that earns a second: what it gives away.
            UnlockMethod::DeviceSession => {
                "Unlocked whenever this Mac is. Anyone who unlocks this Mac can open Shuvbolt."
            }
        };
        let control = choice(s, k, layer, Row::QuickUnlock, "Quick unlock");
        locking.push(p.row(Row::QuickUnlock, "Quick unlock", about, Vec::new(), control));
    }
    if shown.contains(&Row::AppleWatch) {
        let watch = Switch::new(s.touch_id_watch())
            .label("Apple Watch approval")
            .hide_label()
            .disabled(s.touch_id_busy)
            .on_toggle(|s: &mut App| {
                s.press_setting(Row::AppleWatch);
                s.toggle_apple_watch();
            })
            .build(k)
            .key("apple-watch-switch")
            .focusable(false);
        locking.push(p.row(
            Row::AppleWatch,
            "Apple Watch approval",
            "Also allow your Apple Watch to unlock the vaults and approve requests.",
            Vec::new(),
            watch,
        ));
    }
    if shown.contains(&Row::PassphraseAfter) {
        let about = match (method, s.passphrase_after_secs()) {
            (UnlockMethod::TouchId, None) => "Keep your 24-word recovery kit safe.",
            (UnlockMethod::TouchId, Some(_)) => "So you don't forget it.",
            (UnlockMethod::DeviceSession, None) => "Asks again when this Mac restarts.",
            (UnlockMethod::DeviceSession, Some(_)) => "Or sooner, when this Mac restarts.",
            (UnlockMethod::Passphrase, _) => "",
        };
        let control = choice(s, k, layer, Row::PassphraseAfter, "Ask for passphrase");
        locking.push(p.row(
            Row::PassphraseAfter,
            "Ask for passphrase",
            about,
            Vec::new(),
            control,
        ));
    }
    // The timeout, not a countdown: a "locks in 7h 58m" frozen at the last
    // status would be wrong the minute after it was drawn.
    let control = choice(s, k, layer, Row::AutoLock, "Auto-lock");
    locking.push(p.row(
        Row::AutoLock,
        "Auto-lock",
        "Locks the vaults after this long without activity.",
        Vec::new(),
        control,
    ));
    let with_this_mac = method == UnlockMethod::DeviceSession;
    let sleep = Switch::new(s.lock_on_sleep())
        .label("Lock on sleep")
        .hide_label()
        .disabled(with_this_mac)
        .on_toggle(|s: &mut App| {
            s.press_setting(Row::LockOnSleep);
            s.toggle_lock_on_sleep();
        })
        .build(k)
        .key("lock-on-sleep-switch")
        .focusable(false);
    locking.push(p.row(
        Row::LockOnSleep,
        "Lock on sleep",
        if with_this_mac {
            "Always on while this Mac unlocks the vaults."
        } else {
            "Locks when this Mac sleeps or its screen locks."
        },
        Vec::new(),
        sleep,
    ));
    let control = choice(s, k, layer, Row::PasskeyGrace, "Passkey verification grace");
    locking.push(p.row(
        Row::PasskeyGrace,
        "Passkey verification grace",
        "Reuse recent verification or a vault passphrase unlock for browser passkeys. Scripted CLI unlocks also start the window.",
        Vec::new(),
        control,
    ));

    let control = choice(s, k, layer, Row::Clear, "Clear copied secrets");
    let clear = p.row(
        Row::Clear,
        "Clear copied secrets",
        "How long a copied secret stays on the clipboard.",
        Vec::new(),
        control,
    );
    let breaches = Switch::new(s.breach_checks_enabled())
        .label("Check for breached passwords")
        .hide_label()
        .disabled(s.health.setting_busy)
        .on_toggle(|s: &mut App| {
            s.press_setting(Row::Breaches);
            s.toggle_breach_checks();
        })
        .build(k)
        .key("breaches-switch")
        .focusable(false);
    let breach_error = s
        .health
        .setting_error
        .as_ref()
        .map(|error| problem(k, "breach-error", error));
    let breaches = p.row(
        Row::Breaches,
        "Check for breached passwords",
        "Only a 5-character hash prefix goes to Have I Been Pwned.",
        breach_error.into_iter().collect(),
        breaches,
    );

    let (problems, recorder) = crate::shortcut::setting(s, k);
    let mut access = vec![p.row(
        Row::Shortcut,
        "Quick panel",
        if s.hotkey.shortcut.is_some() {
            "Search and copy from any app."
        } else {
            "Without a shortcut, the panel opens only from inside Shuvbolt."
        },
        problems,
        recorder,
    )];
    if let Some(button) = crate::install::setting(s, k) {
        let installed = s
            .installer
            .as_ref()
            .is_some_and(crate::install::Installer::installed);
        access.push(p.row(
            Row::Command,
            "shuvbolt command",
            if installed {
                "Installed. Use your vault from Terminal and scripts."
            } else {
                "Use your vault from Terminal and scripts."
            },
            Vec::new(),
            button,
        ));
    }

    let control = SegmentedControl::new(
        &Theme::ALL.map(|theme| theme.name()),
        Theme::ALL.iter().position(|theme| *theme == s.theme),
    )
    .label("Dark theme")
    .fit()
    .on_pick(|s: &mut App, index, tx| {
        tx.instant();
        s.press_setting(Row::Theme);
        tx.blur();
        s.set_theme(Theme::ALL[index]);
    })
    .build(k)
    .key("theme-picker");
    let theme = p.row(
        Row::Theme,
        "Theme",
        if k.dark {
            "Used when your system is dark"
        } else {
            "Light appearance follows your system"
        },
        Vec::new(),
        control,
    );

    let (show, entries) = crate::activity::setting(s, k);
    let mut activity = vec![p.row(
        Row::Activity,
        "Recent activity",
        "What apps and commands asked your vaults for.",
        Vec::new(),
        show,
    )];
    activity.extend(entries);
    let keyboard = p.row(
        Row::Keyboard,
        "Keyboard shortcuts",
        "See the shortcuts for this app.",
        Vec::new(),
        super::button("Show")
            .on_press(|s: &mut App| {
                s.press_setting(Row::Keyboard);
                s.toggle_shortcuts();
            })
            .build(k)
            .key("keyboard-control")
            .focusable(false),
    );

    let body = col()
        .key("settings-col")
        .w_full()
        .max_w(PAGE_W)
        .gap(22.0)
        .child(
            text("Settings")
                .key("title")
                .font(TITLE)
                .color(k.c.text_strong)
                .px(ROW_PX),
        )
        .children(update(s, k).map(|row| group(k, "Updates", vec![row])))
        .child(group(k, "Security", locking))
        .child(group(k, "Privacy", vec![clear, breaches]))
        .child(group(k, "Quick access", access))
        .child(group(k, "Appearance", vec![theme]))
        .children(devices(s, k).map(|row| group(k, "Devices", vec![row])))
        .child(group(k, "Activity", activity))
        .child(group(k, "Keyboard", vec![keyboard]));
    col()
        .key("settings")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(
            scroll_col("settings-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll_margin(LIST_EDGE)
                .child(
                    col()
                        .key("settings-page")
                        .w_full()
                        .items_center()
                        .px(40.0 - ROW_PX)
                        .pt(4.0)
                        .pb(32.0)
                        .child(body),
                ),
        )
        .child(foot(s, k))
}

/// What every row is drawn with.
struct Paint<'a> {
    s: &'a App,
    k: &'a Kit,
    /// The row the keys are on, while the page shows it.
    keyed: Option<Row>,
}

impl Paint<'_> {
    /// A row: its label over what it does, the control at its end. A press
    /// anywhere on it puts the keys there; only the keys draw where they are,
    /// as a tint the control sits on rather than in.
    fn row(&self, r: Row, label: &str, about: &str, problems: Vec<El>, control: El) -> El {
        let k = self.k;
        // A row's own failure sits under what the setting does, which stays.
        let failed = self
            .s
            .settings_error
            .as_ref()
            .filter(|(key, _)| *key == r.key())
            .map(|(_, message)| problem(k, "setting-error", message));
        let tint = if k.dark {
            k.light(0.05)
        } else {
            k.dark_a(0.04)
        };
        row()
            .key(format!("set-{}", r.key()))
            .role("group")
            .label(label.to_owned())
            .w_full()
            .min_h(52.0)
            .px(ROW_PX)
            .py(10.0)
            .gap(16.0)
            .center_y()
            .fill(if self.keyed == Some(r) {
                tint
            } else {
                Color::TRANSPARENT
            })
            .on_press_tx(move |s: &mut App, tx| {
                tx.instant();
                s.press_setting(r);
            })
            .child(words(k, label, about).children(failed).children(problems))
            .child(control)
    }
}

/// A row's label over what it does. The column has a width to wrap inside
/// before it grows, so a second line is counted in the row's height.
fn words(k: &Kit, label: &str, about: &str) -> El {
    col()
        .key("words")
        .w(120.0)
        .min_w(120.0)
        .grow(1.0)
        .gap(2.0)
        .child(
            text(label.to_owned())
                .key("label")
                .font(k.ty.ui_medium)
                .color(k.c.text_strong),
        )
        .children((!about.is_empty()).then(|| {
            text(about.to_owned())
                .key("about")
                .font(ABOUT)
                .color(k.c.text_muted)
                .wrap()
                .w_full()
        }))
}

fn problem(k: &Kit, key: &str, words: &str) -> El {
    text(words.to_owned())
        .key(key.to_owned())
        .role("alert")
        .font(k.ty.small_medium)
        .color(k.c.danger.fg)
        .wrap()
        .w_full()
        .transition(Transition::opacity())
}

/// A choice row's control: the value in a field, and its options in a menu
/// under it. The field never takes the keys' focus (the row has them); the
/// open menu does, until a choice or Esc closes it. The menu stays inside
/// the page's scroll, clear of the hint bar under it, and the wheel over the
/// page closes it as the page moves, so it never floats away from its field.
fn choice(s: &App, k: &Kit, layer: &mut Vec<El>, r: Row, label: &str) -> El {
    let options: Vec<String> = picks(s, r).into_iter().map(|p| p.words(s)).collect();
    let current = picked(s, r).map(|p| p.words(s));
    let from = layer.len();
    let field = Select::new(r.key(), &options)
        .appearance(SelectAppearance::Field)
        .disabled(s.choice_busy(r))
        .width(SELECT_W)
        .menu_width(SELECT_W)
        .current(current.as_deref())
        .label(label)
        .open(s.open_menu() == Some(r))
        .modal_wheel_outside(true)
        .on_toggle(move |s: &mut App| s.toggle_menu(r))
        // A press that closes it leaves no row lit, as any press does.
        .on_close_tx(|s: &mut App, tx| {
            s.nav.menu = None;
            if !tx.by_keys() {
                s.nav.keyed = false;
            }
        })
        .on_choose(move |s: &mut App, chosen, tx| s.pick(r, chosen, tx.by_keys()))
        .build(k, layer)
        .focusable(false);
    let menu = layer.split_off(from);
    layer.extend(
        menu.into_iter()
            .map(|item| item.anchored_in("settings-scroll")),
    );
    field
}

/// A titled card: its heading on the page's text line, its rows parted by
/// hairlines that stop short of the card's edges.
fn group(k: &Kit, title: &str, rows: Vec<El>) -> El {
    let mut surface = card(k, "card").clip_rounded(crate::view::theme::CARD_RADIUS);
    for (i, r) in rows.into_iter().enumerate() {
        if i > 0 {
            surface = surface.child(
                row()
                    .key(format!("rule{i}"))
                    .w_full()
                    .px(ROW_PX)
                    .child(el().h(1.0).grow(1.0).fill(card_rule(k))),
            );
        }
        surface = surface.child(r);
    }
    col()
        .key(format!("group-{}", title.to_lowercase().replace(' ', "-")))
        .role("group")
        .label(title.to_owned())
        .w_full()
        .gap(7.0)
        .child(
            text(title.to_owned())
                .key("heading")
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .px(ROW_PX)
                .a11y_hidden(),
        )
        .child(surface)
}

/// This device and how many others share the vault: information, with no
/// control, so the keys skip it as they skip the update row.
fn devices(s: &App, k: &Kit) -> Option<El> {
    let device = device_name(s)?;
    let peers = s.status.as_ref().map_or(0, |st| st.peers);
    let online = s.status.as_ref().map_or(0, |st| st.peers_online);
    let shares = match peers {
        0 => {
            "No other devices yet. Run shuvbolt join on the new device, then shuvbolt approve in Terminal."
                .to_owned()
        }
        1 => format!("Shares with 1 other device, {online} online."),
        n => format!("Shares with {n} other devices, {online} online."),
    };
    Some(info(k, "devices", device, &shares))
}

/// Update copy is only shown in offline fixtures. The fork has no updater.
fn update(s: &App, k: &Kit) -> Option<El> {
    if s.daemon.is_live() {
        return None;
    }
    let update = s.status.as_ref()?.update.as_ref()?;
    let label = format!("Shuvbolt {} is out", update.version);
    Some(info(
        k,
        "update",
        &label,
        "Build the new version from source to install it.",
    ))
}

/// An information row: a label over its line, and no control.
fn info(k: &Kit, key: &str, label: &str, detail: &str) -> El {
    row()
        .key(format!("info-{key}"))
        .role("group")
        .label(label.to_owned())
        .w_full()
        .min_h(52.0)
        .px(ROW_PX)
        .py(10.0)
        .center_y()
        .child(words(k, label, detail))
}

/// The page's keys along its foot, as the vault's pages say theirs: what the
/// row the keys are on takes, and nothing it doesn't.
fn foot(s: &App, k: &Kit) -> El {
    let mut keys = Vec::new();
    if s.hotkey.recorder.is_recording() {
        keys.push(hint(k, "h-back", &[cap("Esc")], "Cancel"));
        keys.push(hint(k, "h-clear", &[cap("Backspace")], "No shortcut"));
    } else if s.open_menu().is_some() {
        keys.push(hint(k, "h-move", &["↑", "↓"], "Move"));
        keys.push(hint(k, "h-change", &[cap("Enter")], "Choose"));
        keys.push(hint(k, "h-back", &[cap("Esc")], "Close"));
    } else {
        keys.push(hint(k, "h-move", &["↑", "↓"], "Move"));
        if let Some(r) = s.keyed_row() {
            let does = match r {
                r if s.choice_busy(r) => None,
                r if r.is_choice() => Some("Choose"),
                Row::AppleWatch if s.touch_id_busy => None,
                Row::AppleWatch => Some(turn(s.touch_id_watch())),
                Row::LockOnSleep if s.unlock_method() == UnlockMethod::DeviceSession => None,
                Row::LockOnSleep => Some(turn(s.lock_on_sleep())),
                // Its switch is off limits while a change is on its way.
                Row::Breaches if s.health.setting_busy => None,
                Row::Breaches => Some(turn(s.breach_checks_enabled())),
                Row::Shortcut => Some("Record"),
                Row::Command => Some("Open"),
                Row::Activity if s.activity.open => Some("Hide"),
                Row::Activity => Some("Show"),
                Row::Keyboard => Some("Show"),
                Row::Theme => Some("Change"),
                _ => None,
            };
            keys.extend(does.map(|does| hint(k, "h-change", &[cap("Enter")], does)));
            if (r.is_choice() || r == Row::Theme) && !s.choice_busy(r) {
                keys.push(hint(k, "h-adjust", &["←", "→"], "Adjust"));
            }
            if r == Row::Shortcut {
                let (try_again, reset) = s.shortcut_actions();
                keys.extend(try_again.then(|| hint(k, "h-retry", &["T"], "Try again")));
                keys.extend(reset.then(|| hint(k, "h-reset", &["R"], "Reset")));
            }
        }
        keys.push(hint(k, "h-back", &[cap("Esc")], "Back"));
    }
    row()
        .key("settings-hints")
        .w_full()
        .h(36.0)
        .px(20.0)
        .gap(16.0)
        .center_y()
        .child(
            row()
                .key("h-keys")
                .shrink()
                .min_w(0.0)
                .pr(16.0)
                .gap(16.0)
                .center_y()
                .clip_fade(0.0, 0.0, 16.0, 0.0)
                .children(keys),
        )
        .child(spacer())
        .child(
            row()
                .key("h-help")
                .label("Shortcuts")
                .child(Keybind::new(&Bind::Shortcuts.keycaps()).build(k)),
        )
}

/// What ↵ does to a switch that is `on`.
fn turn(on: bool) -> &'static str {
    if on { "Turn off" } else { "Turn on" }
}
