//! The same chords drive key handling, keycaps and tooltips.

use rune::{Chord, ChordKey, ChordMod, KeyEvent, KeyPlatform, Mods};

/// A modifier was newly pressed while recording a shortcut.
pub(crate) fn added_modifier(mods: Mods, held: Mods) -> bool {
    (mods.ctrl && !held.ctrl)
        || (mods.alt && !held.alt)
        || (mods.shift && !held.shift)
        || (mods.cmd && !held.cmd)
        || (mods.logo && !held.logo)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bind {
    Search,
    Actions,
    Shortcuts,
    Jump(u8),
    New,
    Edit,
    Favorite,
    Delete,
    Trash,
    Security,
    Import,
    Settings,
    Close,
    Lock,
    Open,
    Save,
    SaveEnter,
    Types,
    KindNext,
    KindPrev,
    FixCopy,
    Restore,
    Sidebar,
    PanelFallback,
    CopySecret,
}

impl Bind {
    pub(crate) fn chord(self) -> Chord {
        use ChordKey::{Backspace, Char, Enter, Tab};
        use ChordMod::{Ctrl, Primary, Shift};

        let key = match self {
            Self::Search => Char('f'),
            Self::Actions => Char('k'),
            Self::Shortcuts => Char('/'),
            Self::Jump(n) => Char(char::from(b'0' + n.clamp(1, 9))),
            Self::New => Char('n'),
            Self::Edit => Char('e'),
            Self::Favorite => Char('d'),
            Self::Delete | Self::Trash => Backspace,
            Self::Security => Char('h'),
            Self::Import => Char('i'),
            Self::Settings => Char(','),
            Self::Close => Char('w'),
            Self::Lock => Char('l'),
            Self::Open => Char('o'),
            Self::Save => Char('s'),
            Self::SaveEnter => Enter,
            Self::Types => Char('t'),
            Self::KindNext | Self::KindPrev => Tab,
            Self::FixCopy | Self::CopySecret => Char('c'),
            Self::Restore => Char('r'),
            Self::Sidebar => Char('b'),
            Self::PanelFallback => Char(' '),
        };
        let chord = Chord::new(key).with(match self {
            Self::KindNext | Self::KindPrev => Ctrl,
            _ => Primary,
        });
        match self {
            Self::Trash
            | Self::Security
            | Self::Import
            | Self::KindPrev
            | Self::FixCopy
            | Self::Sidebar
            | Self::PanelFallback => chord.with(Shift),
            _ => chord,
        }
    }

    pub(crate) fn matches(self, ev: &KeyEvent) -> bool {
        self.matches_on(ev, KeyPlatform::current())
    }

    pub(crate) fn matches_on(self, ev: &KeyEvent, platform: KeyPlatform) -> bool {
        let chord = self.chord();
        if platform == KeyPlatform::current() {
            return chord.matches(ev);
        }
        // Rune's matches_on expects the current *host's* cmd alias. When
        // testing another host's event, its explicit physical bits suffice.
        if ev.mods.ctrl || ev.mods.logo {
            let mut event = ev.clone();
            event.mods.cmd = false;
            chord.matches_on(&event, platform)
        } else {
            chord.matches_on(ev, platform)
        }
    }

    pub(crate) fn keycaps(self) -> Vec<String> {
        self.keycaps_on(KeyPlatform::current())
    }

    pub(crate) fn keycaps_on(self, platform: KeyPlatform) -> Vec<String> {
        self.chord().keycaps_on(platform)
    }

    pub(crate) fn label(self) -> String {
        self.chord().label()
    }
}

/// Labels for standalone keys (including modifiers on copy hints).
pub(crate) fn cap(key: &str) -> &'static str {
    match (key, KeyPlatform::current()) {
        ("Shift", KeyPlatform::Mac) => "⇧",
        ("Alt", KeyPlatform::Mac) => "⌥",
        ("Shift", _) => "Shift",
        ("Alt", _) => "Alt",
        ("Esc", KeyPlatform::Mac) => "esc",
        ("Esc", _) => "Esc",
        ("Enter", KeyPlatform::Mac) => "↩",
        ("Enter", _) => "Enter",
        ("Tab", KeyPlatform::Mac) => "⇥",
        ("Tab", _) => "Tab",
        ("Backspace", KeyPlatform::Mac) => "⌫",
        ("Backspace", _) => "Backspace",
        _ => unreachable!("unknown keycap: {key}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Key, Mods};

    #[test]
    fn each_binding_matches_host_events_and_has_distinct_platform_keycaps() {
        use Bind::*;
        let bindings = [
            Search,
            Actions,
            Shortcuts,
            New,
            Edit,
            Favorite,
            Delete,
            Trash,
            Security,
            Import,
            Settings,
            Close,
            Lock,
            Open,
            Save,
            SaveEnter,
            Types,
            KindNext,
            KindPrev,
            FixCopy,
            Restore,
            Sidebar,
            PanelFallback,
            CopySecret,
        ]
        .into_iter()
        .chain((1..=9).map(Jump))
        .collect::<Vec<_>>();

        for platform in [KeyPlatform::Linux, KeyPlatform::Mac] {
            for (i, &bind) in bindings.iter().enumerate() {
                let chord = bind.chord();
                assert!(!chord.has(ChordMod::Super));
                for &other in &bindings[..i] {
                    assert!(
                        !chord.same_keys(&other.chord(), platform),
                        "{bind:?} / {other:?}"
                    );
                }
                let primary = chord.has(ChordMod::Primary);
                let mac = platform == KeyPlatform::Mac;
                let mods = Mods {
                    cmd: primary || !mac,
                    ctrl: !mac || chord.has(ChordMod::Ctrl),
                    logo: mac && primary,
                    shift: chord.has(ChordMod::Shift),
                    ..Mods::default()
                };
                let key = match chord.key() {
                    ChordKey::Char(' ') => Key::Text(" ".into()),
                    ChordKey::Char(c) => Key::Command(c),
                    ChordKey::Enter => Key::Enter,
                    ChordKey::Backspace => Key::Backspace,
                    ChordKey::Tab => Key::Tab,
                    other => panic!("no event for {other:?}"),
                };
                assert!(
                    bind.matches_on(&KeyEvent { key, mods }, platform),
                    "{platform:?} {bind:?}"
                );
                let label = bind.keycaps_on(platform).join(" ");
                if mac {
                    assert!(!label.contains("Ctrl"), "{label}");
                } else {
                    assert!(
                        label.contains("Ctrl") && !label.contains(['⌘', '⇧', '⌥', '⌃']),
                        "{label}"
                    );
                }
            }
        }
    }

    #[test]
    fn actions_reject_extra_modifiers_and_the_logo_key_on_linux() {
        let ctrl = Mods {
            cmd: true,
            ctrl: true,
            ..Mods::default()
        };
        for mods in [
            Mods { alt: true, ..ctrl },
            Mods {
                shift: true,
                ..ctrl
            },
            Mods {
                logo: true,
                ..Mods::default()
            },
            Mods { logo: true, ..ctrl },
        ] {
            let ev = KeyEvent {
                key: Key::Command('k'),
                mods,
            };
            assert!(!Bind::Actions.matches_on(&ev, KeyPlatform::Linux));
        }
        let ev = KeyEvent {
            key: Key::Command('k'),
            mods: Mods { logo: true, ..ctrl },
        };
        assert!(!Bind::Actions.matches_on(&ev, KeyPlatform::Mac));
    }
}
