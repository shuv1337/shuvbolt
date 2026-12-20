//! A disposable vault end to end through the sync layer: three devices sync,
//! one is removed, the recovery root rotates, and the removed device then
//! forges `Member`/`Data` twins and fraud proofs. The `Remove`'s pinned frame
//! ids and the `RotateRecovery`'s pinned previous frame must keep its history,
//! its removal and the new root intact everywhere, including a fresh restore.

use std::collections::{BTreeMap, BTreeSet};

use deadbolt_core::v2::{
    Frame, FrameId, FraudProof, LogKind, MemberBody, MemberOp, RecoverySecret, Rotate,
    SUITE_X25519_WRAP, WRAP_LEN,
};
use deadbolt_core::{Author, DeviceId, Error, Field, FieldType, Vault, VaultId, VaultWrite};
use deadbolt_net::Blob;
use deadbolt_net::application::{self, Addr, Hint, ReceiveStream, State};

/// 2023-11-14, a fixed now.
const NOW_MS: u64 = 1_700_000_000_000;

fn author(seed: u8) -> Author {
    Author::new(
        deadbolt_core::v2::DeviceKeys::from_seed(&[seed; 32]),
        NOW_MS,
    )
}

/// One device holding one vault: the application layer's whole `State`.
struct Device {
    name: &'static str,
    author: Author,
    vault: Vault,
}

impl State for Device {
    type Error = application::Error;

    fn device_id(&self) -> DeviceId {
        self.author.id()
    }

    fn device_name(&self) -> &str {
        self.name
    }

    fn vaults(&self) -> impl Iterator<Item = &Vault> {
        std::iter::once(&self.vault)
    }

    fn hints_for(&self, _: &DeviceId) -> BTreeMap<String, Hint> {
        BTreeMap::new()
    }

    fn update<T>(
        &mut self,
        id: VaultId,
        change: impl FnOnce(&mut VaultWrite<'_>, &Author) -> Result<T, application::Error>,
    ) -> Result<T, Self::Error> {
        assert_eq!(id, self.vault.id());
        let Self { author, vault, .. } = self;
        vault.transact(|w| change(w, author), |_, _| Ok(()))
    }

    fn learn(
        &mut self,
        _: &DeviceId,
        _: &str,
        _: Option<Addr>,
        _: BTreeMap<String, Hint>,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn received(&mut self, _: &DeviceId) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl Device {
    fn join(name: &'static str, author: Author, from: &Device) -> Self {
        let vault = Vault::open(author.keys(), from.vault.frames().cloned()).unwrap();
        Self {
            name,
            author,
            vault,
        }
    }

    fn write(&mut self, name: &str, value: &str) -> FrameId {
        let a = &self.author;
        let fields = vec![("v".into(), Field::new(FieldType::Text, value))];
        self.vault
            .transact(
                |w| w.create_item(a, "login", Some(name.into()), fields),
                |_, _| Ok::<_, Error>(()),
            )
            .unwrap()
            .1
    }

    fn data_frames(&self, of: &DeviceId) -> Vec<Frame> {
        let mut frames: Vec<Frame> = self
            .vault
            .frames()
            .filter(|f| f.header().kind.log_kind() == LogKind::Data && f.header().author == *of)
            .cloned()
            .collect();
        frames.sort_by_key(|f| f.header().seq);
        frames
    }
}

/// One direction of a real sync exchange: `to` says hello, `from` answers
/// with what it is missing, and `to` receives all of it in one stream.
fn sync(from: &mut Device, to: &mut Device) -> usize {
    let (from_id, to_id) = (from.device_id(), to.device_id());
    let hello = application::hello(to, &from_id, None).unwrap();
    let mut out = application::missing_for(from, &to_id, &hello, true).unwrap();
    let mut blobs = Vec::new();
    while let Some(blob) = out.next(from, true).unwrap() {
        blobs.push(blob);
    }
    deliver(to, &from_id, blobs)
}

fn deliver(to: &mut Device, peer: &DeviceId, blobs: Vec<Blob>) -> usize {
    application::receive(to, peer, blobs, true, &mut ReceiveStream::default()).unwrap()
}

fn blob(frame: &Frame) -> Blob {
    Blob::new(frame.encode())
}

/// A well-formed standalone `Rotate` whose wraps are junk: enough for a
/// signed `Member` twin that decodes and verifies.
fn junk_rotate(recipients: impl IntoIterator<Item = DeviceId>, tag: u8) -> Rotate {
    Rotate {
        suite: SUITE_X25519_WRAP,
        parents: vec![],
        commit: [tag; 32],
        back: vec![],
        wraps: recipients
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|id| (id, [tag; WRAP_LEN]))
            .collect(),
    }
}

#[test]
fn disposable_vault_removal_rotation_and_forged_fraud_proofs() {
    let r0 = RecoverySecret::from_bytes([0xd1; 32]);
    let r1 = RecoverySecret::from_bytes([0xd2; 32]);
    let (a_author, b_author, c_author) = (author(0xa1), author(0xb2), author(0xc3));
    let (b_id, c_id) = (b_author.id(), c_author.id());

    // A creates the vault and adds B; B joins with A's history.
    let (vault, _) = Vault::create(&r0, &a_author, "disposable", "a").unwrap();
    let mut a = Device {
        name: "a",
        author: a_author,
        vault,
    };
    let a_id = a.device_id();
    a.write("a1", "from a");
    let consent = b_author.join_consent(&a.vault.id(), &a_id);
    let kem = b_author.keys().kem_public();
    let a_author = &a.author;
    a.vault
        .transact(
            |w| w.add(a_author, b_id, kem, consent),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let mut b = Device::join("b", b_author, &a);

    // B writes data and admits C (B's own `Member` seq 0), then syncs it all to A.
    b.write("b1", "from b #1");
    b.write("b2", "from b #2");
    let consent = c_author.join_consent(&b.vault.id(), &b_id);
    let kem = c_author.keys().kem_public();
    let b_author = &b.author;
    let add_c = b
        .vault
        .transact(
            |w| w.add(b_author, c_id, kem, consent),
            |_, _| Ok::<_, Error>(()),
        )
        .unwrap();
    let mut c = Device::join("c", c_author, &b);
    assert!(sync(&mut b, &mut a) > 0);
    assert!(sync(&mut a, &mut b) == 0);
    assert_eq!(a.vault.items().len(), 3);
    assert!(a.vault.is_member(&c_id));

    // A removes B: the `Remove` pins B's last counted `Data` frame and its
    // `Member` tip, and survives a wire round trip.
    let b_data = a.data_frames(&b_id);
    assert_eq!(b_data.len(), 2);
    let a_author = &a.author;
    let remove = a
        .vault
        .transact(|w| w.remove(a_author, b_id), |_, _| Ok::<_, Error>(()))
        .unwrap();
    let remove_frame = a.vault.frame(&remove).unwrap().clone();
    let decoded = Frame::decode(&remove_frame.encode()).unwrap();
    assert_eq!(decoded.id(), remove);
    let Some(MemberOp::Remove {
        device,
        last_seen_seq,
        pinned_data,
        pinned_member,
    }) = decoded.member_body().and_then(|body| body.op.as_ref())
    else {
        panic!("not a remove: {decoded:?}");
    };
    assert_eq!(*device, b_id);
    assert_eq!(*last_seen_seq, Some(1));
    assert_eq!(*pinned_data, Some(b_data[1].id()));
    assert_eq!(*pinned_member, Some((0, add_c)));
    assert!(a.vault.was_removed(&b_id) && !a.vault.is_member(&b_id));

    // The root rotates on A: `RotateRecovery` pins the root's previous
    // `Member` frame, and also survives a wire round trip.
    let old_root = r0.recovery_id();
    let rotate = a
        .vault
        .transact(|w| w.rotate_recovery(&r0, &r1), |_, _| Ok::<_, Error>(()))
        .unwrap();
    let rotate_frame = Frame::decode(&a.vault.frame(&rotate).unwrap().encode()).unwrap();
    let Some(MemberOp::RotateRecovery {
        new,
        pinned_prev_member,
        ..
    }) = rotate_frame.member_body().and_then(|body| body.op.as_ref())
    else {
        panic!("not a rotate recovery: {rotate_frame:?}");
    };
    assert_eq!(*new, r1.recovery_id());
    let h = rotate_frame.header();
    assert_eq!(h.author, old_root);
    assert!(h.seq > 0, "the root wrote its genesis first");
    assert_eq!(*pinned_prev_member, Some((h.seq - 1, h.prev)));
    assert_eq!(a.vault.recovery_root(), Some(r1.recovery_id()));

    // C learns of both over sync; B, removed, learns only of its removal.
    assert!(sync(&mut a, &mut c) > 0);
    assert!(c.vault.was_removed(&b_id) && c.vault.is_member(&c_id));
    assert_eq!(c.vault.recovery_root(), Some(r1.recovery_id()));
    assert!(sync(&mut a, &mut b) > 0);
    assert!(b.vault.was_removed(&b_id));

    // Removed B forges a `Member` seq 0 twin of its admission of C and a
    // `Data` seq 0 twin, then tries to push them to A and C over sync.
    let real_d0 = &b_data[0];
    let fake_m0 = Frame::sign_member(
        b.author.keys().sign_key(),
        b.vault.id(),
        0,
        FrameId::ZERO,
        MemberBody {
            deps: a
                .vault
                .frame(&add_c)
                .unwrap()
                .member_body()
                .unwrap()
                .deps
                .clone(),
            op: None,
            rotate: Some(junk_rotate([old_root, b_id], 0x66)),
        },
    )
    .unwrap();
    let fake_d0 = Frame::seal_data(
        b.author.keys().sign_key(),
        b.vault.id(),
        0,
        FrameId::ZERO,
        real_d0.header().epoch,
        &deadbolt_core::v2::EpochKey::from_bytes([0x67; 32]),
        b"evil",
    )
    .unwrap();
    for victim in [&mut a, &mut c] {
        assert!(
            victim
                .vault
                .membership()
                .is_pinned_member_conflict(&b_id, 0, &fake_m0.id())
        );
        assert_eq!(
            deliver(victim, &b_id, vec![blob(&fake_m0), blob(&fake_d0)]),
            0
        );
        assert!(victim.vault.frame(&fake_m0.id()).is_none());
        assert!(victim.vault.frame(&fake_d0.id()).is_none());
    }

    // Fraud proofs built from those twins arrive anyway (out of band). They
    // must not void B's pinned history, reinstate B, or freeze the root.
    let add_c_frame = a.vault.frame(&add_c).unwrap().clone();
    let proofs = [
        FraudProof::from_frames(&add_c_frame, &fake_m0).unwrap(),
        FraudProof::from_frames(real_d0, &fake_d0).unwrap(),
    ];
    let check = |v: &Vault| {
        assert!(v.is_member(&a_id) && v.is_member(&c_id));
        assert!(v.was_removed(&b_id) && !v.is_member(&b_id));
        assert_eq!(v.membership().removed.get(&b_id), Some(&Some(1)));
        assert!(v.membership().authorized_frames.contains(&remove));
        assert!(v.membership().authorized_frames.contains(&add_c));
        assert!(!v.membership().recovery_frozen);
        assert_eq!(v.recovery_root(), Some(r1.recovery_id()));
        assert!(v.parked().is_empty());
    };
    for victim in [&mut a, &mut c] {
        assert_eq!(victim.vault.add_proofs(proofs), 2);
        check(&victim.vault);
        let names: BTreeSet<_> = victim
            .vault
            .items()
            .into_iter()
            .filter_map(|item| item.name)
            .collect();
        assert_eq!(names, ["a1", "b1", "b2"].map(String::from).into());
    }

    // A and C still converge with each other after the attack.
    let heads = a.vault.heads().encode();
    sync(&mut a, &mut c);
    sync(&mut c, &mut a);
    assert_eq!(a.vault.heads().encode(), heads);
    assert_eq!(c.vault.heads().encode(), heads);

    // A fresh restore from the new recovery root agrees, proofs and all.
    let mut restored = Vault::open_as(
        r1.recovery_id(),
        &r1.kem_secret(),
        a.vault.frames().cloned(),
    )
    .unwrap();
    restored.add_proofs(proofs);
    check(&restored);
    let items: BTreeMap<_, _> = restored
        .items()
        .into_iter()
        .map(|item| (item.name.unwrap(), item.fields["v"].value.to_string()))
        .collect();
    assert_eq!(
        items,
        [
            ("a1".to_string(), "from a".to_string()),
            ("b1".to_string(), "from b #1".to_string()),
            ("b2".to_string(), "from b #2".to_string()),
        ]
        .into()
    );
}
