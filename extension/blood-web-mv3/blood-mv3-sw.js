// blood-mv3-sw.js: service worker for blood-web MV3 extensions. App-agnostic.
// Keeps the latest top-frame capture per tab in chrome.storage.session, keyed "bw.capture.<tabId>",
// and the pending WebAuthn call per tab under "bw.webauthn.<tabId>", each with the origin taken
// from the sender, never from the page. Badges the tab and opens the popup for WebAuthn calls.
const KEY = (tabId) => "bw.capture." + tabId;
const WEBAUTHN = (tabId) => "bw.webauthn." + tabId;
const WEBAUTHN_TTL_MS = 60000;

function askExpiresAt(ask) {
  if (!ask || typeof ask !== "object") return 0;
  if (typeof ask.expires_at === "number" && Number.isFinite(ask.expires_at) && ask.expires_at > 0) return ask.expires_at;
  if (typeof ask.expiresAt === "number" && Number.isFinite(ask.expiresAt) && ask.expiresAt > 0) return ask.expiresAt;
  if (typeof ask.ts === "number" && Number.isFinite(ask.ts)) {
    const ttl = (typeof ask.ttl_ms === "number" && Number.isFinite(ask.ttl_ms) && ask.ttl_ms > 0)
      ? Math.min(ask.ttl_ms, WEBAUTHN_TTL_MS)
      : WEBAUTHN_TTL_MS;
    return ask.ts + ttl;
  }
  return Infinity;
}

// Content scripts never read storage: keep chrome.storage.local (sealed vault, device secret
// key) out of reach of web renderer processes (Chrome 139+; older Chrome keeps the default).
const trustedOnly = () => chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => {});
trustedOnly();
chrome.runtime.onInstalled.addListener(trustedOnly);
chrome.runtime.onStartup.addListener(trustedOnly);

// Per-tab FIFO queue serializing WebAuthn session mutations (new request, cancel, keyed clear)
// so concurrent callbacks for `(tabId, callId)` cannot interleave or clobber a newer request.
const tabQueues = new Map();
function enqueueTab(tabId, fn) {
  const prev = tabQueues.get(tabId) || Promise.resolve();
  const next = prev.catch(() => {}).then(fn);
  const tail = next.finally(() => { if (tabQueues.get(tabId) === tail) tabQueues.delete(tabId); });
  tabQueues.set(tabId, tail);
  return next;
}

// The document's real origin is sender.origin; a sandboxed page (CSP sandbox) on victim.com has
// URL https://victim.com/... but origin "null", and must not be credited with victim.com.
function topFrame(sender) {
  const tab = sender.tab;
  if (sender.id !== chrome.runtime.id || !tab || typeof tab.id !== "number" || sender.frameId !== 0 || !sender.url) return null;
  let origin;
  try { origin = new URL(sender.url).origin; } catch { return null; }
  if (typeof sender.origin !== "string" || sender.origin !== origin) return null;
  return /^https?:/.test(origin) ? { tab: tab.id, origin } : null;
}

chrome.runtime.onMessage.addListener((msg, sender, send) => {
  // Conditional WebAuthn cleanup & close authorization from extension pages (popup),
  // serialized per-tab inside `enqueueTab` and keyed strictly by (tabId, callId).
  if (msg && sender.id === chrome.runtime.id && !sender.tab && msg.bw === "webauthn.clear") {
    const { tabId, callId, clearSession, clearBadge } = msg;
    if (typeof tabId !== "number" || typeof callId !== "number") {
      send({ ok: false, cleared: false, canClose: false });
      return false;
    }
    enqueueTab(tabId, async () => {
      const key = WEBAUTHN(tabId);
      const got = await chrome.storage.session.get(key);
      const cur = got[key];
      if (cur && cur.id !== callId) return { ok: true, cleared: false, canClose: false, activeCallId: cur.id };
      let cleared = false;
      if (clearSession && cur && cur.id === callId) {
        await chrome.storage.session.remove(key);
        cleared = true;
      }
      if (clearBadge) {
        const badge = cur ? "key" : await chrome.action.getBadgeText({ tabId }).catch(() => "");
        if ((cur && cur.id === callId) || (!cur && badge === "key")) {
          await chrome.action.setBadgeText({ tabId, text: "" });
          cleared = true;
        }
      }
      return { ok: true, cleared, canClose: true };
    }).then((r) => send(r), () => send({ ok: false, cleared: false, canClose: false }));
    return true;
  }

  if (msg && sender.id === chrome.runtime.id && !sender.tab && msg.bw === "webauthn.can_close") {
    const { tabId, callId } = msg;
    if (typeof tabId !== "number" || typeof callId !== "number") {
      send({ ok: false, canClose: false });
      return false;
    }
    enqueueTab(tabId, async () => {
      const key = WEBAUTHN(tabId);
      const cur = (await chrome.storage.session.get(key))[key];
      const active = cur && Date.now() < askExpiresAt(cur);
      return { ok: true, canClose: !active, ...(active ? { activeCallId: cur.id } : {}) };
    }).then((r) => send(r), () => send({ ok: false, canClose: false }));
    return true;
  }

  const at = msg && topFrame(sender);
  if (!at) return false;
  if (msg.bw === "capture" && Array.isArray(msg.fields)) {
    const fields = msg.fields.slice(0, 64);
    chrome.storage.session.set({ [KEY(at.tab)]: { origin: at.origin, ts: Date.now(), fields } })
      .then(() => chrome.action.setBadgeText({ tabId: at.tab, text: "1" }))
      .catch(() => {});
  } else if (msg.bw === "webauthn" && typeof msg.id === "number" && (msg.kind === "create" || msg.kind === "get")) {
    const now = Date.now();
    const rawTtl = Number(msg.ttl_ms ?? msg.timeout);
    const ttlMs = Math.min(Math.max(1000, Number.isFinite(rawTtl) && rawTtl > 0 ? rawTtl : WEBAUTHN_TTL_MS), WEBAUTHN_TTL_MS);
    const rawExp = Number(msg.expires_at ?? msg.expiresAt);
    const expiresAt = Number.isFinite(rawExp) && rawExp > 0 ? Math.min(rawExp, now + ttlMs) : now + ttlMs;
    const ask = {
      id: msg.id,
      kind: msg.kind,
      origin: at.origin,
      ts: now,
      ttl_ms: ttlMs,
      expires_at: expiresAt,
      expiresAt,
      options: msg.options || {},
    };
    enqueueTab(at.tab, async () => {
      const key = WEBAUTHN(at.tab);
      const prev = (await chrome.storage.session.get(key))[key];
      const prevActive = prev && typeof prev.id === "number" && prev.id !== msg.id && Date.now() < askExpiresAt(prev);
      if (prevActive) {
        // Never orphan an active WebAuthn request behind the popup's back; reject the duplicate.
        return { ok: false, error: { name: "AbortError", message: "Another WebAuthn request is already in progress" } };
      }
      await chrome.storage.session.set({ [key]: ask });
      await chrome.action.setBadgeText({ tabId: at.tab, text: "key" });
      await chrome.action.openPopup({ windowId: sender.tab.windowId }).catch(() => {});
      return { queued: true };
    }).then((r) => send(r), () => send({ fallback: true }));
    return true;
  } else if ((msg.bw === "webauthn.cancel" || msg.bw === "webauthn.clear") && typeof (msg.callId ?? msg.id) === "number") {
    const callId = msg.callId ?? msg.id;
    enqueueTab(at.tab, async () => {
      const key = WEBAUTHN(at.tab);
      const got = await chrome.storage.session.get(key);
      if (got[key]?.id === callId) {
        await chrome.storage.session.remove(key);
        const badge = await chrome.action.getBadgeText({ tabId: at.tab }).catch(() => "");
        if (badge === "key") await chrome.action.setBadgeText({ tabId: at.tab, text: "" });
        return { ok: true, cleared: true };
      }
      return { ok: true, cleared: false };
    }).then((r) => send(r), () => send({ ok: false, cleared: false }));
    return true;
  }
  return false;
});

// Clear stale per-tab WebAuthn requests on navigation/reload, and re-apply login capture badges after load.
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === "loading") {
    enqueueTab(tabId, async () => {
      const key = WEBAUTHN(tabId);
      const cur = (await chrome.storage.session.get(key))[key];
      if (cur) {
        await chrome.storage.session.remove(key);
        const badge = await chrome.action.getBadgeText({ tabId }).catch(() => "");
        if (badge === "key") await chrome.action.setBadgeText({ tabId, text: "" });
      }
    }).catch(() => {});
    return;
  }
  if (info.status !== "complete") return;
  chrome.storage.session.get(KEY(tabId))
    .then((got) => { if (got[KEY(tabId)]) return chrome.action.setBadgeText({ tabId, text: "1" }); })
    .catch(() => {});
});

chrome.tabs.onRemoved.addListener((tabId) => {
  enqueueTab(tabId, () => chrome.storage.session.remove([KEY(tabId), WEBAUTHN(tabId)])).catch(() => {});
});

// Auto-lock: an extension page that writes session keys `bw.lock_at` (epoch ms) and `bw.lock_keys`
// (comma-separated session keys) gets those keys removed at that time, or as soon as the OS
// screen locks, even while no extension page is open.
const LOCK_ALARM = "bw.lock";
const lockNow = () => chrome.storage.session.get("bw.lock_keys")
  .then((got) => {
    const keys = String(got["bw.lock_keys"] || "").split(",").filter(Boolean);
    return chrome.storage.session.remove([...keys, "bw.lock_at", "bw.lock_keys"]);
  })
  .then(() => chrome.storage.local.remove("secret_key"))
  .then(() => chrome.alarms.clear(LOCK_ALARM))
  .catch(() => {});

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "session" || !changes["bw.lock_at"]) return;
  const when = changes["bw.lock_at"].newValue;
  if (typeof when === "number") chrome.alarms.create(LOCK_ALARM, { when: Math.max(when, Date.now() + 1000) });
  else chrome.alarms.clear(LOCK_ALARM).catch(() => {});
});
chrome.alarms.onAlarm.addListener((a) => { if (a.name === LOCK_ALARM) lockNow(); });
if (chrome.idle) chrome.idle.onStateChanged.addListener((state) => { if (state === "locked") lockNow(); });
