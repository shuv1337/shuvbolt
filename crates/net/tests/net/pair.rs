use std::{sync::Mutex, time::Duration};

use crate::support::*;
use deadbolt_net::{
    Blob, Error, HandlerError, Inviter, Joiner, PairingCode, PairingContext, PairingOptions,
};

#[derive(Default)]
struct NewDevice {
    offer: Mutex<Option<Vec<u8>>>,
    welcome: Mutex<Option<Vec<Vec<u8>>>>,
}

#[derive(Default)]
struct Frames(Vec<Vec<u8>>);
impl deadbolt_net::WelcomeSink for Frames {
    fn push(&mut self, frame: Blob) -> Result<(), HandlerError> {
        self.0.push(frame.to_vec());
        Ok(())
    }
}
impl Joiner for NewDevice {
    type Welcome = Frames;
    async fn join(&self, ctx: &PairingContext, offer: Vec<u8>) -> Result<Vec<u8>, HandlerError> {
        *self.offer.lock().unwrap() = Some(offer.clone());
        // Like real join consent: bound to the joining and the inviting device.
        let mut join = b"consent:".to_vec();
        join.extend_from_slice(&offer);
        join.extend_from_slice(&ctx.local);
        join.extend_from_slice(&ctx.remote);
        Ok(join)
    }

    async fn receive(&self, _ctx: &PairingContext, welcome: Frames) -> Result<(), HandlerError> {
        *self.welcome.lock().unwrap() = Some(welcome.0);
        Ok(())
    }
}

#[derive(Default)]
struct ExistingDevice {
    reject_join: bool,
    join: Mutex<Option<Vec<u8>>>,
}

impl Inviter for ExistingDevice {
    async fn offer(&self, _ctx: &PairingContext) -> Result<Vec<u8>, HandlerError> {
        Ok(b"vault-1".to_vec())
    }

    async fn welcome(
        &self,
        ctx: &PairingContext,
        join: Vec<u8>,
    ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        let mut expected = b"consent:vault-1".to_vec();
        expected.extend_from_slice(&ctx.remote);
        expected.extend_from_slice(&ctx.local);
        if self.reject_join || join != expected {
            return Err("bad join".into());
        }
        *self.join.lock().unwrap() = Some(join);
        Ok(Box::new(
            [
                Blob::new(b"add".to_vec()),
                Blob::new(b"membership-log".to_vec()),
                Blob::new(b"data".to_vec()),
            ]
            .into_iter()
            .map(Ok),
        ))
    }
}

/// An existing device whose welcome is slow, as a vault's history through a relay
/// that throttles the connection is: `entries` blobs of `size` bytes, the first after
/// `first_after` and one every `every` from then on.
#[derive(Clone, Copy, Default)]
struct SlowDevice {
    first_after: Duration,
    every: Duration,
    entries: usize,
    size: usize,
}

impl Inviter for SlowDevice {
    async fn offer(&self, _ctx: &PairingContext) -> Result<Vec<u8>, HandlerError> {
        Ok(b"vault-1".to_vec())
    }

    async fn welcome(
        &self,
        _ctx: &PairingContext,
        _join: Vec<u8>,
    ) -> Result<deadbolt_net::Outgoing<'_>, HandlerError> {
        tokio::time::sleep(self.first_after).await;
        let Self { every, size, .. } = *self;
        Ok(Box::new((0..self.entries).map(move |_| {
            pause(every);
            Ok(Blob::new(vec![7; size]))
        })))
    }
}

/// Holds up the calling task alone, where a handler has no `await` to sleep at: the
/// rest of the runtime, the connection's own tasks among it, goes on.
fn pause(time: Duration) {
    tokio::task::block_in_place(|| std::thread::sleep(time));
}

fn code() -> PairingCode {
    PairingCode::generate().unwrap()
}

/// Looks only briefly for a device, for tests where none is waiting.
fn quick() -> PairingOptions {
    PairingOptions {
        find_timeout: Duration::from_secs(1),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_then_sync() {
    let new = TestNode::new(Store::with(&[])).await;
    let existing = TestNode::new(Store::with(&["m:add-existing", "d:item"])).await;

    let code = code();
    let listener = within(
        existing
            .node
            .start_pairing(&code, PairingOptions::default()),
    )
    .await
    .unwrap();
    // The code travels as text, typed by a person.
    let typed: PairingCode = code
        .to_string()
        .to_uppercase()
        .replace('-', " ")
        .parse()
        .unwrap();

    let joiner = NewDevice::default();
    let inviter = ExistingDevice::default();
    let (invited, joined) = within(async {
        tokio::join!(
            listener.complete(&inviter),
            new.node.pair(&typed, PairingOptions::default(), &joiner)
        )
    })
    .await;
    assert_eq!(joined.unwrap().peer, existing.id());
    assert_eq!(invited.unwrap().peer, new.id());

    assert_eq!(
        joiner.offer.lock().unwrap().as_deref(),
        Some(&b"vault-1"[..])
    );
    assert!(inviter.join.lock().unwrap().is_some());
    assert_eq!(
        joiner.welcome.lock().unwrap().clone().unwrap(),
        vec![
            b"add".to_vec(),
            b"membership-log".to_vec(),
            b"data".to_vec()
        ]
    );

    // After applying the welcome, both consider each other members and can sync.
    existing.members.add(new.id());
    new.members.add(existing.id());
    let outcome = within(new.node.sync(existing.node.addr())).await.unwrap();
    assert_eq!(outcome.received, 2);
    assert_eq!(new.store.sorted(), ["d:item", "m:add-existing"]);
}

/// Looks for a device for `find` and lets the exchange after stand still for `idle`.
fn bounds(find: Duration, idle: Duration) -> PairingOptions {
    PairingOptions {
        find_timeout: find,
        idle_timeout: idle,
        ..Default::default()
    }
}

/// Finding the device ends once the code is proven to it. A welcome that then takes
/// longer than `find_timeout`, and longer than `idle_timeout` too, still arrives
/// whole, because it never stands still that long.
#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_outlasting_the_find_timeout_still_arrives() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let code = code();
    // Room for a loaded machine to find the device, and for each entry to come.
    let options = bounds(Duration::from_secs(4), Duration::from_secs(3));
    let listener = within(existing.node.start_pairing(&code, options))
        .await
        .unwrap();
    let inviter = SlowDevice {
        every: Duration::from_millis(500),
        entries: 10,
        size: 64 * 1024,
        ..Default::default()
    };
    // Its own task, so its pauses hold up the welcome and not the new device, which
    // has to be waiting on the stream for its clocks to count.
    let invited = tokio::spawn(async move { listener.complete(&inviter).await });
    let joiner = NewDevice::default();
    let started = std::time::Instant::now();
    let joined = within(new.node.pair(&code, options, &joiner)).await;
    assert!(
        started.elapsed() > options.find_timeout.max(options.idle_timeout),
        "the welcome took only {:?}",
        started.elapsed()
    );
    assert_eq!(joined.unwrap().peer, existing.id());
    assert_eq!(within(invited).await.unwrap().unwrap().peer, new.id());
    let welcome = joiner.welcome.lock().unwrap().take().unwrap();
    assert_eq!(welcome.len(), 10);
    assert!(welcome.iter().all(|entry| entry.len() == 64 * 1024));
}

/// A welcome that never comes fails at the idle bound, as a stall: the device was
/// found and the code was right, so nothing says otherwise. The existing device
/// hears why, and the code stays spent.
#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_that_stands_still_fails_as_a_stall_not_as_no_device() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let other = TestNode::new(Store::with(&[])).await;
    let code = code();
    let idle = Duration::from_millis(500);
    let listener = within(
        existing
            .node
            .start_pairing(&code, PairingOptions::default()),
    )
    .await
    .unwrap();
    let inviter = SlowDevice {
        first_after: 4 * T,
        ..Default::default()
    };
    let joiner = NewDevice::default();
    let started = std::time::Instant::now();
    let (invited, joined) = within(async {
        tokio::join!(
            listener.complete(&inviter),
            new.node.pair(&code, bounds(T, idle), &joiner)
        )
    })
    .await;
    assert!(matches!(joined, Err(Error::PairingStalled)), "{joined:?}");
    assert!(started.elapsed() >= idle, "{:?}", started.elapsed());
    assert!(
        matches!(&invited, Err(Error::Remote(why)) if why == "the pairing stalled"),
        "{invited:?}"
    );
    assert!(joiner.welcome.lock().unwrap().is_none());
    let again = within(other.node.pair(&code, quick(), &joiner)).await;
    assert!(matches!(again, Err(Error::PairingCodeUsed)), "{again:?}");
}

/// Whether [`Stuck`] may take the welcome again. One test holds it, so one flag does.
static UNSTUCK: (Mutex<bool>, std::sync::Condvar) = (Mutex::new(false), std::sync::Condvar::new());

/// Lets [`Stuck`] go when the test ends, however it ends.
struct Unstick;

impl Drop for Unstick {
    fn drop(&mut self) {
        *UNSTUCK.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
        UNSTUCK.1.notify_all();
    }
}

/// A new device that stops taking the welcome at its first entry, with its
/// connection alive, until the test lets it go.
#[derive(Default)]
struct Stuck;

impl deadbolt_net::WelcomeSink for Stuck {
    fn push(&mut self, _: Blob) -> Result<(), HandlerError> {
        tokio::task::block_in_place(|| {
            let stuck = UNSTUCK.0.lock().unwrap_or_else(|e| e.into_inner());
            drop(UNSTUCK.1.wait_while(stuck, |free| !*free));
        });
        Ok(())
    }
}

impl Joiner for Stuck {
    type Welcome = Stuck;
    async fn join(&self, _: &PairingContext, _: Vec<u8>) -> Result<Vec<u8>, HandlerError> {
        Ok(b"join".to_vec())
    }
    async fn receive(&self, _: &PairingContext, _: Stuck) -> Result<(), HandlerError> {
        Ok(())
    }
}

/// The existing device's side of the same bound: a welcome nobody is taking stops
/// being written, where it used to wait for as long as the connection lived.
#[tokio::test(flavor = "multi_thread")]
async fn a_welcome_nobody_takes_stalls_the_existing_device() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let code = code();
    let idle = Duration::from_millis(500);
    let listener = within(existing.node.start_pairing(&code, bounds(T, idle)))
        .await
        .unwrap();
    // More than the connection will buffer for a reader that takes nothing.
    let inviter = SlowDevice {
        entries: 64,
        size: 1024 * 1024,
        ..Default::default()
    };
    let unstick = Unstick;
    let joining = tokio::spawn(async move {
        new.node
            .pair(&code, PairingOptions::default(), &Stuck)
            .await
    });
    // Only the stall ends this: the new device takes nothing until it is let go.
    let invited = within(listener.complete(&inviter)).await;
    assert!(matches!(invited, Err(Error::PairingStalled)), "{invited:?}");
    drop(unstick);
    let joined = within(joining).await.unwrap();
    assert!(
        matches!(&joined, Err(Error::Remote(why)) if why == "the pairing stalled"),
        "{joined:?}"
    );
}

/// A new device that proves the code and then never sends its join, with its
/// connection alive.
struct Silent;

impl Joiner for Silent {
    type Welcome = Frames;
    async fn join(&self, _: &PairingContext, _: Vec<u8>) -> Result<Vec<u8>, HandlerError> {
        std::future::pending().await
    }
    async fn receive(&self, _: &PairingContext, _: Frames) -> Result<(), HandlerError> {
        Ok(())
    }
}

/// A new device that proved the code owes its join at once: one that goes quiet with
/// its connection alive (keep-alives go on) no longer holds the existing device, and
/// the one pairing it can run, for as long as that connection lives.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_silent_after_the_code_stalls_the_existing_device() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let code = code();
    let idle = Duration::from_millis(500);
    let listener = within(existing.node.start_pairing(&code, bounds(T, idle)))
        .await
        .unwrap();
    let inviter = ExistingDevice::default();
    let started = std::time::Instant::now();
    let (invited, joined) = within(async {
        tokio::join!(
            listener.complete(&inviter),
            new.node.pair(&code, PairingOptions::default(), &Silent)
        )
    })
    .await;
    assert!(matches!(invited, Err(Error::PairingStalled)), "{invited:?}");
    assert!(started.elapsed() >= idle, "{:?}", started.elapsed());
    // The connection was alive throughout: the new device reads why it was let go.
    assert!(
        matches!(&joined, Err(Error::Remote(why)) if why == "the pairing stalled"),
        "{joined:?}"
    );
    assert!(
        inviter.join.lock().unwrap().is_none(),
        "nobody was admitted"
    );
}

/// A new device that takes the whole welcome and then never answers, with its
/// connection alive: a frozen page, a check that never returns.
struct Mute;

impl Joiner for Mute {
    type Welcome = Frames;
    async fn join(&self, _: &PairingContext, _: Vec<u8>) -> Result<Vec<u8>, HandlerError> {
        Ok(b"join".to_vec())
    }
    async fn receive(&self, _: &PairingContext, _: Frames) -> Result<(), HandlerError> {
        std::future::pending().await
    }
}

/// A welcome small enough to be written whole at once, so the new device's reads
/// are the only thing between the last write and its answer.
const SMALL: SlowDevice = SlowDevice {
    first_after: Duration::ZERO,
    every: Duration::ZERO,
    entries: 3,
    size: 64 * 1024,
};

/// A new device silent after the welcome frees the existing device, where it used to
/// hold its one pairing for as long as the connection lived; the code stays spent.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_silent_after_the_welcome_stalls_the_existing_device() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let other = TestNode::new(Store::with(&[])).await;
    let code = code();
    let idle = Duration::from_millis(500);
    let listener = within(existing.node.start_pairing(&code, bounds(T, idle)))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let (invited, joined) = within(async {
        tokio::join!(
            listener.complete(&SMALL),
            new.node.pair(&code, PairingOptions::default(), &Mute)
        )
    })
    .await;
    assert!(matches!(invited, Err(Error::PairingStalled)), "{invited:?}");
    // It had four idle bounds to answer once the welcome reached it.
    assert!(started.elapsed() >= 4 * idle, "{:?}", started.elapsed());
    assert!(
        matches!(&joined, Err(Error::Remote(why)) if why == "the pairing stalled"),
        "{joined:?}"
    );
    let again = within(other.node.pair(&code, quick(), &NewDevice::default())).await;
    assert!(matches!(again, Err(Error::PairingCodeUsed)), "{again:?}");
}

/// A welcome sink that takes each entry slowly, holding up its reader's task alone.
#[derive(Default)]
struct SlowSink;

impl deadbolt_net::WelcomeSink for SlowSink {
    fn push(&mut self, _: Blob) -> Result<(), HandlerError> {
        pause(TAKE_EACH);
        Ok(())
    }
}

/// Reading and checking take 2.4 s each, both past this and 4.8 s together: 3.2 s
/// under the existing device's 8 s budget, and 5 s under the test's watchdog.
const SLOW_IDLE: Duration = Duration::from_secs(2);
/// Three entries take longer than the idle bound to read.
const TAKE_EACH: Duration = Duration::from_millis(800);

/// A new device slow to read the end of the welcome and slow to check it.
struct Careful;

impl Joiner for Careful {
    type Welcome = SlowSink;
    async fn join(&self, _: &PairingContext, _: Vec<u8>) -> Result<Vec<u8>, HandlerError> {
        Ok(b"join".to_vec())
    }
    async fn receive(&self, _: &PairingContext, _: SlowSink) -> Result<(), HandlerError> {
        tokio::time::sleep(SLOW_IDLE + SLOW_IDLE / 5).await;
        Ok(())
    }
}

/// Reading the welcome's last bytes and checking it each take longer than the idle
/// bound and together less than the four the existing device gives: the welcome
/// counts as delivered once the transport acknowledged it, read or not, and the
/// check has a budget of its own, so the pairing still completes.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_slow_to_read_and_check_the_welcome_still_pairs() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let code = code();
    let options = bounds(T, SLOW_IDLE);
    let listener = within(existing.node.start_pairing(&code, options))
        .await
        .unwrap();
    // Its own task: the new device's slow reads hold up only theirs.
    let invited = tokio::spawn(async move { listener.complete(&SMALL).await });
    let started = std::time::Instant::now();
    let joined = within(new.node.pair(&code, PairingOptions::default(), &Careful)).await;
    assert_eq!(joined.unwrap().peer, existing.id());
    assert_eq!(within(invited).await.unwrap().unwrap().peer, new.id());
    assert!(started.elapsed() > 2 * SLOW_IDLE, "{:?}", started.elapsed());
}

/// A mistyped code names another rendezvous key, so it finds no device and spends
/// nothing: the right code still works afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_finds_no_device_and_spends_nothing() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let code = code();
    let listener = within(
        existing
            .node
            .start_pairing(&code, PairingOptions::default()),
    )
    .await
    .unwrap();
    let joiner = NewDevice::default();
    let inviter = ExistingDevice::default();
    let (joined, (wrong, right)) = within(async {
        tokio::join!(listener.complete(&inviter), async {
            let wrong = new.node.pair(&self::code(), quick(), &joiner).await;
            let right = new
                .node
                .pair(&code, PairingOptions::default(), &joiner)
                .await;
            (wrong, right)
        })
    })
    .await;
    assert!(matches!(wrong, Err(Error::PairingNotFound)), "{wrong:?}");
    assert_eq!(right.unwrap().peer, existing.id());
    assert_eq!(joined.unwrap().peer, new.id());
}

/// Once used, the code fails loudly for anyone else, so the legitimate device learns
/// that someone else may have used it.
#[tokio::test(flavor = "multi_thread")]
async fn a_used_code_fails_loudly() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let other = TestNode::new(Store::with(&[])).await;

    let code = code();
    let listener = within(
        existing
            .node
            .start_pairing(&code, PairingOptions::default()),
    )
    .await
    .unwrap();
    let joiner = NewDevice::default();
    let inviter = ExistingDevice::default();
    let (invited, joined) = within(async {
        tokio::join!(
            listener.complete(&inviter),
            new.node.pair(&code, PairingOptions::default(), &joiner)
        )
    })
    .await;
    joined.unwrap();
    invited.unwrap();

    let again = within(other.node.pair(&code, quick(), &joiner)).await;
    assert!(matches!(again, Err(Error::PairingCodeUsed)), "{again:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_expires() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;

    let code = code();
    let listener = within(existing.node.start_pairing(
        &code,
        PairingOptions {
            ttl: Duration::from_millis(300),
            ..Default::default()
        },
    ))
    .await
    .unwrap();
    let result = within(listener.complete(&ExistingDevice::default())).await;
    assert!(matches!(result, Err(Error::PairingExpired)), "{result:?}");

    let late = within(new.node.pair(&code, quick(), &NewDevice::default())).await;
    assert!(matches!(late, Err(Error::PairingNotFound)), "{late:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_code_is_refused_even_while_its_listener_is_alive() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let code = code();
    let _listener = within(existing.node.start_pairing(
        &code,
        PairingOptions {
            ttl: Duration::from_millis(200),
            ..Default::default()
        },
    ))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let late = within(new.node.pair(&code, quick(), &NewDevice::default())).await;
    assert!(matches!(late, Err(Error::PairingNotFound)), "{late:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_pairing_once_the_listener_is_dropped() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let code = code();
    drop(
        within(
            existing
                .node
                .start_pairing(&code, PairingOptions::default()),
        )
        .await
        .unwrap(),
    );
    let result = within(new.node.pair(&code, quick(), &NewDevice::default())).await;
    assert!(matches!(result, Err(Error::PairingNotFound)), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_cannot_pair_with_its_own_code() {
    let existing = TestNode::new(Store::with(&[])).await;
    let code = code();
    let _listener = within(
        existing
            .node
            .start_pairing(&code, PairingOptions::default()),
    )
    .await
    .unwrap();
    let result = within(existing.node.pair(
        &code,
        PairingOptions::default(),
        &NewDevice::default(),
    ))
    .await;
    assert!(matches!(result, Err(Error::OwnCode)), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_join_reports_error_to_new_device() {
    let existing = TestNode::new(Store::with(&[])).await;
    let new = TestNode::new(Store::with(&[])).await;
    let code = code();
    let listener = within(
        existing
            .node
            .start_pairing(&code, PairingOptions::default()),
    )
    .await
    .unwrap();
    let joiner = NewDevice::default();
    let inviter = ExistingDevice {
        reject_join: true,
        ..Default::default()
    };
    let (invited, joined) = within(async {
        tokio::join!(
            listener.complete(&inviter),
            new.node.pair(&code, PairingOptions::default(), &joiner)
        )
    })
    .await;
    assert!(matches!(invited, Err(Error::Handler(_))), "{invited:?}");
    assert!(
        matches!(&joined, Err(Error::Remote(m)) if m.contains("bad join")),
        "{joined:?}"
    );
    assert!(joiner.welcome.lock().unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_does_not_bypass_sync_gate() {
    // A device dialing the pair ALPN is not thereby a member for sync.
    let existing = TestNode::new(Store::with(&["private"])).await;
    let new = TestNode::new(Store::with(&[])).await;
    new.members.add(existing.id());
    let _listener = within(
        existing
            .node
            .start_pairing(&code(), PairingOptions::default()),
    )
    .await
    .unwrap();
    let result = within(async {
        let conn = new.node.connect(existing.node.addr()).await?;
        conn.sync().await
    })
    .await;
    assert!(
        matches!(result, Err(Error::MembershipRejected(_))),
        "{result:?}"
    );
    assert_eq!(existing.store.calls(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_peer_can_still_pair_into_another_vault() {
    let (a, b) = pair_of_members(&["a1"], &["b1"]).await;
    let conn = within(b.node.connect(a.node.addr())).await.unwrap();
    within(conn.sync()).await.unwrap();

    // A removes B from their only shared vault, closing the active sync connection.
    a.members.remove(&b.id());
    assert_eq!(a.node.enforce_membership(), 1);
    within(conn.closed()).await;
    assert!(matches!(
        within(a.node.connect(b.node.addr())).await,
        Err(Error::NotAMember(_))
    ));

    // Later, A pairs B into a different vault without restarting A's node.
    let code = code();
    let listener = within(a.node.start_pairing(&code, PairingOptions::default()))
        .await
        .unwrap();
    let joiner = NewDevice::default();
    let inviter = ExistingDevice::default();
    let (invited, joined) = within(async {
        tokio::join!(
            listener.complete(&inviter),
            b.node.pair(&code, PairingOptions::default(), &joiner)
        )
    })
    .await;
    assert_eq!(joined.unwrap().peer, a.id());
    assert_eq!(invited.unwrap().peer, b.id());
}

/// The real rendezvous: n0's pkarr relay and relays. Needs the internet, so it only
/// runs when asked: `cargo test -p deadbolt-net --test net pairs_through_n0 -- --ignored`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the internet"]
async fn pairs_through_n0() {
    let existing =
        TestNode::with_config(Store::with(&[]), deadbolt_net::NodeConfig::new(key())).await;
    let new = TestNode::with_config(Store::with(&[]), deadbolt_net::NodeConfig::new(key())).await;
    let code = code();
    let listener = existing
        .node
        .start_pairing(&code, PairingOptions::default())
        .await
        .unwrap();
    let joiner = NewDevice::default();
    let inviter = ExistingDevice::default();
    let (invited, joined) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(
            listener.complete(&inviter),
            new.node.pair(&code, PairingOptions::default(), &joiner)
        )
    })
    .await
    .unwrap();
    assert_eq!(joined.unwrap().peer, existing.id());
    assert_eq!(invited.unwrap().peer, new.id());
    let again = new.node.pair(&code, quick(), &joiner).await;
    assert!(matches!(again, Err(Error::PairingCodeUsed)), "{again:?}");
}
