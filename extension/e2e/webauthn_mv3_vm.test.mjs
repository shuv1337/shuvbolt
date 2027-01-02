// Node VM behavioral regression tests for extension/blood-web-mv3/blood-mv3-{page,content,sw,popup}.js
// Covers Astra #7: shared effective deadline min(requestTimeout, 60_000) across page -> content ->
// SW -> popup AND immediate popup invalidation/replacement on chrome.storage.session.onChanged
// (plus fallback chrome.storage.onChanged filtered by area === "session").
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const mv3Dir = path.resolve(here, "..", "blood-web-mv3");
const readScript = (name) => fs.readFileSync(path.join(mv3Dir, name), "utf8");

function makeHarness({ hasSessionOnChanged = true, hasStorageOnChanged = true } = {}) {
  let now = 1_700_000_000_000;
  let nextTimerId = 1;
  const timers = new Map();

  function fakeSetTimeout(fn, delay) {
    const id = nextTimerId++;
    timers.set(id, { id, fn, at: now + Math.max(0, Number(delay) || 0) });
    return id;
  }
  function fakeClearTimeout(id) {
    timers.delete(id);
  }
  async function flushMicrotasks(rounds = 12) {
    for (let i = 0; i < rounds; i++) await Promise.resolve();
  }
  async function advanceTime(ms) {
    const target = now + ms;
    while (true) {
      let earliest = null;
      for (const t of timers.values()) {
        if (t.at <= target && (!earliest || t.at < earliest.at)) earliest = t;
      }
      if (!earliest) break;
      now = earliest.at;
      timers.delete(earliest.id);
      earliest.fn();
      await flushMicrotasks();
    }
    now = target;
    await flushMicrotasks();
  }

  class FakeDate extends Date {
    constructor(...args) {
      if (args.length === 0) super(now);
      else super(...args);
    }
    static now() { return now; }
  }

  const sessionStore = new Map();
  const localStore = new Map();
  const badges = new Map();
  const sessionListeners = [];
  const globalStorageListeners = [];
  const swMsgListeners = [];
  const contentMsgListeners = [];
  let popupOpenCount = 0;
  let popupClosed = false;

  function fireStorageChanged(areaName, changes) {
    if (areaName === "session" && hasSessionOnChanged) {
      for (const fn of sessionListeners) fn(changes);
    }
    if (hasStorageOnChanged) {
      for (const fn of globalStorageListeners) fn(changes, areaName);
    }
  }

  function makeArea(map, areaName, includeOnChanged) {
    const area = {
      async get(keys) {
        const out = {};
        const list = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Array.from(map.keys());
        for (const k of list) {
          if (map.has(k)) out[k] = structuredClone(map.get(k));
        }
        return out;
      },
      async set(items) {
        const changes = {};
        for (const [k, v] of Object.entries(items)) {
          const oldValue = map.has(k) ? structuredClone(map.get(k)) : undefined;
          map.set(k, structuredClone(v));
          changes[k] = { oldValue, newValue: structuredClone(v) };
        }
        fireStorageChanged(areaName, changes);
      },
      async remove(keys) {
        const list = Array.isArray(keys) ? keys : [keys];
        const changes = {};
        for (const k of list) {
          if (!map.has(k)) continue;
          const oldValue = structuredClone(map.get(k));
          map.delete(k);
          changes[k] = { oldValue, newValue: undefined };
        }
        if (Object.keys(changes).length > 0) fireStorageChanged(areaName, changes);
      },
      async setAccessLevel() {},
    };
    if (includeOnChanged) {
      area.onChanged = { addListener: (fn) => sessionListeners.push(fn) };
    }
    return area;
  }

  const runtimeId = "deadbolt-test-ext";
  function makeStorageApi(forPopup) {
    const useSessionEv = forPopup ? hasSessionOnChanged : true;
    const useGlobalEv = forPopup ? hasStorageOnChanged : true;
    const api = {
      session: makeArea(sessionStore, "session", useSessionEv),
      local: makeArea(localStore, "local", false),
    };
    if (useGlobalEv) {
      api.onChanged = { addListener: (fn) => globalStorageListeners.push(fn) };
    }
    return api;
  }

  function dispatchRuntimeMessage(msg, sender) {
    return new Promise((resolve) => {
      let replied = false;
      const send = (resp) => {
        if (replied) return;
        replied = true;
        resolve(resp);
      };
      for (const fn of swMsgListeners) {
        const asyncResp = fn(msg, sender, send);
        if (asyncResp === true || replied) return;
      }
      resolve(undefined);
    });
  }

  function makeChrome(sender, { forPopup = false } = {}) {
    return {
      runtime: {
        id: runtimeId,
        onInstalled: { addListener() {} },
        onStartup: { addListener() {} },
        onMessage: {
          addListener: (fn) => {
            if (sender.tab) contentMsgListeners.push(fn);
            else swMsgListeners.push(fn);
          },
        },
        sendMessage: (msg) => dispatchRuntimeMessage(msg, sender),
      },
      storage: makeStorageApi(forPopup),
      action: {
        async setBadgeText({ tabId, text }) { badges.set(tabId, text); },
        async getBadgeText({ tabId }) { return badges.get(tabId) || ""; },
        async openPopup() { popupOpenCount += 1; },
      },
      tabs: {
        onUpdated: { addListener() {} },
        onRemoved: { addListener() {} },
        async query() { return [{ id: 7, url: "https://github.com/login", windowId: 1 }]; },
        async sendMessage(tabId, msg) {
          return new Promise((resolve) => {
            for (const fn of contentMsgListeners) {
              fn(msg, { id: runtimeId }, resolve);
            }
          });
        },
      },
      alarms: {
        create() {},
        async clear() {},
        onAlarm: { addListener() {} },
      },
      idle: { onStateChanged: { addListener() {} } },
      scripting: { async executeScript() {} },
      offscreen: { async hasDocument() { return true; }, async createDocument() {} },
    };
  }

  // 1. Load Service Worker
  const swCtx = vm.createContext({
    Date: FakeDate,
    URL,
    Promise,
    Map,
    Set,
    Array,
    Object,
    Number,
    String,
    Math,
    chrome: makeChrome({ id: runtimeId }),
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
  });
  vm.runInContext(readScript("blood-mv3-sw.js"), swCtx);

  // 2. Load Page + Content scripts linked by a paired MessageChannel
  function makeMessageChannel() {
    const p1 = { onmessage: null, postMessage(data) { queueMicrotask(() => p2.onmessage?.({ data })); } };
    const p2 = { onmessage: null, postMessage(data) { queueMicrotask(() => p1.onmessage?.({ data })); } };
    return { port1: p1, port2: p2 };
  }

  const pageWindowListeners = [];
  let nativeCreateCalls = 0;
  let nativeGetCalls = 0;
  class FakeCredentialsContainer {}
  FakeCredentialsContainer.prototype.create = async () => { nativeCreateCalls += 1; return { native: "create" }; };
  FakeCredentialsContainer.prototype.get = async () => { nativeGetCalls += 1; return { native: "get" }; };

  const pageWindow = {
    isSecureContext: true,
    addEventListener(type, fn) { pageWindowListeners.push({ type, fn }); },
    removeEventListener(type, fn) {
      const idx = pageWindowListeners.findIndex((x) => x.type === type && x.fn === fn);
      if (idx >= 0) pageWindowListeners.splice(idx, 1);
    },
  };
  pageWindow.top = pageWindow;

  const pageCtx = vm.createContext({
    Date: FakeDate,
    window: pageWindow,
    globalThis: null,
    CredentialsContainer: FakeCredentialsContainer,
    DOMException,
    crypto: { getRandomValues: (arr) => crypto.webcrypto.getRandomValues(arr) },
    btoa: (s) => Buffer.from(s, "binary").toString("base64"),
    atob: (s) => Buffer.from(s, "base64").toString("binary"),
    ArrayBuffer,
    Uint8Array,
    Uint32Array,
    Promise,
    Map,
    Set,
    Symbol,
    Object,
    Array,
    Number,
    String,
  });
  pageCtx.globalThis = pageCtx;
  vm.runInContext(readScript("blood-mv3-page.js"), pageCtx);

  const contentWindow = {
    postMessage(data, _origin, transfer) {
      for (const l of [...pageWindowListeners]) {
        if (l.type !== "message") continue;
        l.fn({
          isTrusted: true,
          source: pageWindow,
          data,
          ports: transfer,
          stopImmediatePropagation() {},
        });
      }
    },
  };
  contentWindow.top = contentWindow;

  const contentCtx = vm.createContext({
    Date: FakeDate,
    window: contentWindow,
    globalThis: null,
    location: { origin: "https://github.com", href: "https://github.com/login" },
    document: { addEventListener() {}, querySelectorAll: () => [], forms: [] },
    MessageChannel: function () { return makeMessageChannel(); },
    chrome: makeChrome({
      id: runtimeId,
      tab: { id: 7, windowId: 1 },
      frameId: 0,
      url: "https://github.com/login",
      origin: "https://github.com",
    }),
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    Promise,
    Map,
    Array,
    Object,
    Number,
    String,
    Math,
    JSON,
    URL,
  });
  contentCtx.globalThis = contentCtx;
  vm.runInContext(readScript("blood-mv3-content.js"), contentCtx);

  // 3. Load Popup bridge script
  const popupWindow = {
    close() { popupClosed = true; },
  };
  const popupCtx = vm.createContext({
    Date: FakeDate,
    window: popupWindow,
    chrome: makeChrome({ id: runtimeId }, { forPopup: true }),
    TextDecoder,
    Uint8Array,
    crypto: { getRandomValues: (arr) => crypto.webcrypto.getRandomValues(arr) },
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    Promise,
    Map,
    Array,
    Object,
    Number,
    String,
    JSON,
  });
  vm.runInContext(readScript("blood-mv3-popup.js"), popupCtx);

  const popupReplies = [];
  const te = new TextEncoder();
  function sendPopupReq(obj) {
    popupWindow.__bw_caps.audio(te.encode(JSON.stringify(obj)), (text) => {
      popupReplies.push(JSON.parse(text));
    });
  }

  return {
    getNow: () => now,
    jumpClockOnly: (ms) => { now += ms; },
    advanceTime,
    flushMicrotasks,
    sessionStore,
    badges,
    popupReplies,
    sendPopupReq,
    getPopupOpenCount: () => popupOpenCount,
    getPopupClosed: () => popupClosed,
    getNativeCounts: () => ({ create: nativeCreateCalls, get: nativeGetCalls }),
    credentials: new FakeCredentialsContainer(),
    swSend: (msg, sender = { id: runtimeId }) => dispatchRuntimeMessage(msg, sender),
  };
}

// --- Test 1: 1s short timeout expires across content -> SW -> popup AND triggers immediate popup invalidation ---
{
  const h = makeHarness({ hasSessionOnChanged: true, hasStorageOnChanged: true });
  const t0 = h.getNow();

  // Mount popup bridge so `pushEvent` is wired (mimics `boot.tab` on popup mount).
  h.sendPopupReq({ op: "tab", tag: "boot.tab" });
  await h.flushMicrotasks();

  // Start WebAuthn get with short 1s timeout.
  const webauthnPromise = h.credentials.get({
    publicKey: {
      rpId: "github.com",
      challenge: new Uint8Array([1, 2, 3, 4]),
      timeout: 1000,
    },
  });
  await h.flushMicrotasks();

  // SW stored ask with shared 1s deadline (`ttl_ms: 1000`, `expires_at: t0 + 1000`) and badged tab.
  const stored = h.sessionStore.get("bw.webauthn.7");
  assert.ok(stored, "expected bw.webauthn.7 in session storage");
  assert.equal(stored.ttl_ms, 1000);
  assert.equal(stored.expires_at, t0 + 1000);
  assert.equal(stored.expiresAt, t0 + 1000);
  assert.equal(h.badges.get(7), "key");
  assert.equal(h.getPopupOpenCount(), 1);

  // Popup immediately received ONE deduped `webauthn.changed` event (even though both
  // storage.session.onChanged and storage.onChanged fired!).
  const changedAdd = h.popupReplies.filter((r) => r.tag === "webauthn.changed");
  assert.equal(changedAdd.length, 1);
  assert.equal(changedAdd[0].value.tab, 7);
  assert.equal(changedAdd[0].value.ask.id, stored.id);
  assert.equal(changedAdd[0].value.ask.expires_at, t0 + 1000);

  // Before 1s (at +500ms): duplicate request on same tab is rejected by SW with AbortError.
  await h.advanceTime(500);
  const dupResp = await h.swSend(
    { bw: "webauthn", id: stored.id + 1, kind: "get", ttl_ms: 1000, options: {} },
    { id: "deadbolt-test-ext", tab: { id: 7, windowId: 1 }, frameId: 0, url: "https://github.com/login", origin: "https://github.com" },
  );
  assert.equal(dupResp.ok, false);
  assert.equal(dupResp.error.name, "AbortError");

  // Advance remaining 500ms (total 1000ms): content times out, rejects page with NotAllowedError,
  // SW removes bw.webauthn.7 + clears badge, and popup IMMEDIATELY receives webauthn.changed { ask: null }!
  let caughtErr = null;
  webauthnPromise.catch((e) => { caughtErr = e; });
  await h.advanceTime(500);

  assert.ok(caughtErr, "expected page WebAuthn promise to reject at 1000ms");
  assert.equal(caughtErr.name, "NotAllowedError");
  assert.equal(h.sessionStore.has("bw.webauthn.7"), false);
  assert.equal(h.badges.get(7), "");

  const changedAll = h.popupReplies.filter((r) => r.tag === "webauthn.changed");
  assert.equal(changedAll.length, 2, "expected exactly 1 add + 1 removal (deduped across both listeners)");
  assert.equal(changedAll[1].value.tab, 7);
  assert.equal(changedAll[1].value.ask, null);
}

// --- Test 2: SW enforces expires_at even if content clear hasn't arrived yet (short 1s deadline) ---
{
  const h = makeHarness({ hasSessionOnChanged: true, hasStorageOnChanged: false });
  const t0 = h.getNow();
  const sender = { id: "deadbolt-test-ext", tab: { id: 7, windowId: 1 }, frameId: 0, url: "https://github.com/login", origin: "https://github.com" };

  // Directly queue a 1s request in SW (no content timer clearing it).
  const r1 = await h.swSend({ bw: "webauthn", id: 5001, kind: "get", ttl_ms: 1000, expires_at: t0 + 1000, options: {} }, sender);
  assert.equal(r1.queued, true);
  assert.equal(h.sessionStore.get("bw.webauthn.7").expires_at, t0 + 1000);

  // At +999ms, still active: can_close is false and duplicate is AbortError.
  await h.advanceTime(999);
  const cc1 = await h.swSend({ bw: "webauthn.can_close", tabId: 7, callId: 5001 });
  assert.equal(cc1.canClose, false);

  // At +1000ms (1ms later): SW recognizes short deadline expired! can_close is true and new request succeeds!
  await h.advanceTime(1);
  const cc2 = await h.swSend({ bw: "webauthn.can_close", tabId: 7, callId: 5001 });
  assert.equal(cc2.canClose, true);
  const r2 = await h.swSend({ bw: "webauthn", id: 5002, kind: "create", ttl_ms: 300000, expires_at: t0 + 999999, options: {} }, sender);
  assert.equal(r2.queued, true);
  // Oversized timeout MUST be clamped to 60_000ms in SW!
  const stored2 = h.sessionStore.get("bw.webauthn.7");
  assert.equal(stored2.id, 5002);
  assert.equal(stored2.ttl_ms, 60000);
  assert.equal(stored2.expires_at, h.getNow() + 60000);
}

// --- Test 3: Fallback chrome.storage.onChanged (area === "session") when storage.session.onChanged is absent ---
{
  const h = makeHarness({ hasSessionOnChanged: false, hasStorageOnChanged: true });
  h.sendPopupReq({ op: "tab", tag: "boot.tab" });
  await h.flushMicrotasks();

  const sender = { id: "deadbolt-test-ext", tab: { id: 7, windowId: 1 }, frameId: 0, url: "https://github.com/login", origin: "https://github.com" };
  await h.swSend({ bw: "webauthn", id: 7001, kind: "get", ttl_ms: 1000, options: {} }, sender);
  await h.flushMicrotasks();

  // Expire 7001 and replace with 7002 -> popup receives replacement event via storage.onChanged(area === "session").
  await h.advanceTime(1000);
  await h.swSend({ bw: "webauthn", id: 7002, kind: "create", ttl_ms: 2000, options: {} }, sender);
  await h.flushMicrotasks();

  // Remove 7002 via cancel -> popup immediately receives invalidation { ask: null }.
  await h.swSend({ bw: "webauthn.cancel", id: 7002 }, sender);
  await h.flushMicrotasks();

  const changed = h.popupReplies.filter((r) => r.tag === "webauthn.changed");
  assert.equal(changed.length, 3);
  assert.equal(changed[0].value.ask.id, 7001);
  assert.equal(changed[1].value.ask.id, 7002);
  assert.equal(changed[2].value.ask, null);
}

// --- Test 4: Delayed content timer — answer() enforces expiresAt and runs keyed timeout cleanup ---
for (const reply of [
  { ok: true, result: { credentialId: "AA", clientDataJSON: "AA", authenticatorData: "AA", signature: "AA", userHandle: "" } },
  { ok: false, fallback: true },
]) {
  const h = makeHarness();
  let err = null, resolved = false;
  h.credentials.get({ publicKey: { rpId: "github.com", challenge: new Uint8Array([1, 2, 3, 4]), timeout: 1000 } }).then(() => { resolved = true; }, (e) => { err = e; });
  await h.flushMicrotasks();
  const stored = h.sessionStore.get("bw.webauthn.7");
  assert.ok(stored && h.badges.get(7) === "key");
  h.jumpClockOnly(1000); // Advance wall clock past expiresAt WITHOUT firing the overdue timer.
  h.sendPopupReq({ op: "tab.send", tab: 7, msg: { bw: "webauthn.reply", id: stored.id, origin: "https://github.com", ...reply }, tag: "webauthn.sent" });
  await h.flushMicrotasks(24);
  assert.ok(!resolved && err?.name === "NotAllowedError" && !h.sessionStore.has("bw.webauthn.7") && h.badges.get(7) === "" && h.getNativeCounts().get === 0);
}

console.log("ok: webauthn_mv3_vm.test.mjs (4/4 scenarios passed)");
