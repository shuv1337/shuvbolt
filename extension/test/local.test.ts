// The extension's own vault, as the background sees it (bg/local.ts), over a
// fake offscreen document; and the auto-lock rules (bg/auto-lock.ts).

import { beforeEach, describe, expect, jest, spyOn, test } from "bun:test"
import { AutoLocker, cleanAutoLock, DEFAULT_AUTO_LOCK, idleOver, LOCK_KEY } from "../src/bg/auto-lock"
import { HostError } from "../src/bg/backend"
import { backoff, LocalVault, type Offscreen } from "../src/bg/local"
import { JOIN_TIMING_KEY, UNLOCK_TIMING_KEY, WAIT_MS, type VaultRequest, type VaultResponse } from "../src/bg/vault-messages"
import { Waits } from "../src/bg/waits"
import type { Status } from "../src/messages"
import { PROTOCOL } from "../src/protocol"
import { Settings } from "../src/vault/settings"
import { installChrome, settle, type FakeChrome } from "./chrome"

let fake: FakeChrome

/** A vault that answers browser requests with `browser` and page requests with `page`. */
function offscreen(browser: (body: Record<string, unknown>) => unknown, page: (body: Record<string, unknown>) => unknown = () => ({ ok: null })) {
  const asked: VaultRequest[] = []
  let locks = 0
  const off: Offscreen = {
    async request(message): Promise<VaultResponse> {
      asked.push(message)
      const body = JSON.parse(message.json) as Record<string, unknown>
      return { json: JSON.stringify(message.kind === "browser" ? browser(body) : page(body)) }
    },
    async lock() {
      locks++
    },
  }
  return { off, asked, locks: () => locks }
}

const hello = (status: string) => ({ type: "hello", protocol: PROTOCOL, version: "0.1.0", status, capabilities: ["list", "fill", "unlock-prompt"] })
const TIMING = {
  coldStart: 0, startupMs: 50, wasmMs: 20, idbMs: 15,
  storeBytes: 7_340_032, walBytes: 7_200_000, packBytes: 0, chunks: 4_071,
  workerMs: 570, kdfMs: 119, localMs: 1, engineMs: 437, durableMs: 1, publishMs: 1,
  firstPopupMs: 820, requestWaitMs: 210, workerStallMs: 70, durableWaitMs: 35,
  syncPeersTried: 5, syncPeersReached: 2, syncFramesIn: 12, syncFramesOut: 7, syncBytesIn: 24_000, syncBytesOut: 8_000,
}
const DIAGNOSTICS = {
  workerStallMs: 92, durableWaitMs: 48,
  syncPeersTried: 6, syncPeersReached: 3, syncFramesIn: 14, syncFramesOut: 9, syncBytesIn: 28_000, syncBytesOut: 10_000,
}
const JOIN_TIMING = { totalMs: 61_250, bytesReceived: 5_242_880, waitTurns: 4, longestGapMs: 875 }

beforeEach(() => {
  fake = installChrome()
})

describe("LocalVault", () => {
  test("menu links use the passive worker channel and accept only exact requested same-vault pairs", async () => {
    const ref = (item: string, vault = "a") => `${vault.repeat(64)}:${item.repeat(32)}`
    const refs = [ref("1"), ref("2"), ref("3"), ref("4")]
    const { off, asked } = offscreen(() => null, () => ({
      ok: { [ref("1")]: ref("5"), [ref("2")]: ref("5", "b"), [ref("3")]: "short", [ref("4")]: ref("4"), [ref("6")]: ref("5") },
    }))
    const vault = new LocalVault(off)
    let uses = 0
    vault.used = () => uses++
    expect(await vault.menuLinks("https://www.example.com", "example.com", refs)).toEqual(new Map([[ref("1"), ref("5")]]))
    expect(asked.map(({ kind, json }) => [kind, JSON.parse(json)])).toEqual([
      ["page", { type: "menu-links", origin: "https://www.example.com", rpId: "example.com", refs }],
    ])
    expect(uses).toBe(0)
  })

  test("a stalled menu link lookup returns no links within the short menu deadline", async () => {
    const vault = new LocalVault({ request: () => new Promise(() => {}), lock: async () => {} })
    const ref = `${"a".repeat(64)}:${"1".repeat(32)}`
    expect(await vault.menuLinks("https://www.example.com", "example.com", [ref])).toEqual(new Map())
  }, 2000)

  test("pairing's waits have no deadline here: an answer long after the old one is the answer", async () => {
    for (const [type, old] of [["join-start", 120_000], ["device-add-wait", 6 * 60_000]] as const) {
      const asked: VaultRequest[] = []
      let answer!: (response: VaultResponse) => void
      const vault = new LocalVault({ request: (message) => (asked.push(message), new Promise((r) => (answer = r))), lock: async () => {} })
      let reply: unknown
      jest.useFakeTimers()
      try {
        void vault.page({ type }).then((r) => (reply = r))
        jest.advanceTimersByTime(10 * old)
      } finally {
        jest.useRealTimers()
      }
      await settle()
      expect(reply).toBeUndefined()
      // The device's own word ends it, whatever it is.
      answer({ json: JSON.stringify({ ok: { vault: "personal", inviter: "studio" } }) })
      await settle()
      expect(reply).toEqual({ ok: { vault: "personal", inviter: "studio" } })
      expect(asked).toMatchObject([{ kind: "page", wait: { id: expect.any(String), resume: false } }])
      expect(JSON.parse(asked[0].json)).toEqual({ type })
    }
  })

  test("everything else a page asks still gives up in time, and asks for no turns", async () => {
    const asked: VaultRequest[] = []
    const vault = new LocalVault({ request: (message) => (asked.push(message), new Promise(() => {})), lock: async () => {} })
    jest.useFakeTimers()
    try {
      const reply = vault.page({ type: "device-add" })
      jest.advanceTimersByTime(60_000)
      expect(await reply).toEqual({ error: { code: null, message: "Shuvbolt didn't answer in time." } })
      expect(asked[0].wait).toBeUndefined()
    } finally {
      jest.useRealTimers()
    }
  })

  test("a pairing wait still running is passed on as pending, and counts as no use", async () => {
    const { off } = offscreen(() => null)
    off.request = async () => ({ pending: true })
    const vault = new LocalVault(off)
    let uses = 0
    vault.used = () => uses++
    expect(await vault.page({ type: "join-start", code: "violin-garden-tiger-lamp", name: "Chrome" })).toEqual({ pending: true })
    expect(uses).toBe(0)
  })

  test("a lost pairing wait returns wait-lost without counting as a use", async () => {
    const asked: VaultRequest[] = []
    const vault = new LocalVault({
      request: async (message) => {
        asked.push(message)
        return { lost: true }
      },
      lock: async () => {},
    })
    let uses = 0
    vault.used = () => uses++
    const wait = { id: "attempt-1", resume: true }
    expect(await vault.page({ type: "join-start", code: "violin-garden-tiger-lamp", name: "Chrome" }, wait)).toEqual({
      error: { code: "wait-lost", message: "The pairing wait was interrupted. Try again." },
    })
    expect(asked).toMatchObject([{ kind: "page", wait }])
    expect("wait" in JSON.parse(asked[0].json)).toBe(false)
    expect(uses).toBe(0)
  })

  test("hello says where the device stands, as its own", async () => {
    for (const [said, state] of [
      ["ready", "ready"],
      ["locked", "locked"],
      ["not-set-up", "not-set-up"],
    ] as const) {
      const { off } = offscreen(() => hello(said))
      const vault = new LocalVault(off, async () => {})
      await vault.connect()
      expect(vault.status.state).toBe(state)
      expect((vault.status as Status & { device?: true }).device).toBe(true)
      expect(vault.capabilities).toContain("learn")
    }
  })

  test("popup status checks don't feed back into more loads, but real changes still notify", async () => {
    let state = "ready"
    const { off } = offscreen(() => hello(state))
    const vault = new LocalVault(off)
    await vault.connect()
    const events: string[] = []
    vault.onChange((status, change) => events.push(change ?? status.state))
    await vault.reconnectNow()
    expect(events).toEqual([])
    vault.heard("items")
    state = "locked"
    await vault.reconnectNow()
    await vault.reconnectNow()
    expect(events).toEqual(["items", "locked"])
  })

  test("a vault that doesn't answer is unavailable, never ready", async () => {
    const off: Offscreen = { request: async () => ({ error: "Shuvbolt's vault didn't start." }), lock: async () => {} }
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    expect(vault.status).toMatchObject({ state: "unavailable", device: true })
  })

  test("replies are checked, and errors keep their codes", async () => {
    const { off } = offscreen((body) => {
      if (body.type === "hello") return hello("ready")
      if (body.type === "list") return { type: "list", site: "example.com", accounts: [] }
      if (body.type === "fill") return { type: "error", code: "domain_mismatch", message: "not this site's" }
      return { type: "fill", values: {} }
    })
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    expect(await vault.send({ type: "list", origin: "https://example.com" })).toEqual({ type: "list", site: "example.com", accounts: [] })
    const err = await vault.send({ type: "fill", origin: "https://example.com", ref: "a".repeat(64) + ":" + "b".repeat(32), want: ["password"] }).catch((e) => e)
    expect(err).toBeInstanceOf(HostError)
    expect((err as HostError).code).toBe("domain_mismatch")
    const wrong = await vault.send({ type: "check", origin: "https://example.com", password: "x" }).catch((e) => e)
    expect((wrong as HostError).message).toContain("Expected a check reply")
  })

  test("a vault that locked under a request is followed", async () => {
    let status = "ready"
    const { off } = offscreen((body) => (body.type === "hello" ? hello(status) : { type: "error", code: "locked", message: "Shuvbolt is locked" }))
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    status = "locked"
    await vault.send({ type: "list", origin: "https://example.com" }).catch(() => {})
    await new Promise((r) => setTimeout(r, 0))
    expect(vault.status.state).toBe("locked")
  })

  test("its events move the status, and tell listeners the items changed", async () => {
    const { off } = offscreen(() => hello("ready"))
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    const heard: Array<[string, string | undefined]> = []
    vault.onChange((s, change) => heard.push([s.state, change]))
    vault.heard("items")
    vault.heard("locked")
    expect(heard).toEqual([
      ["ready", "items"],
      ["locked", "locked"],
    ])
  })

  test("Unlock from a page's menu opens the extension's own unlock, never a field in the page", async () => {
    let opened = 0
    const { off } = offscreen(() => hello("locked"))
    const vault = new LocalVault(off, async () => {
      opened++
    })
    await vault.connect()
    expect(await vault.unlockPrompt()).toEqual({ type: "unlock-prompt", app: true })
    expect(opened).toBe(1)
  })

  test("a successful unlock keeps its numbers-only worker breakdown after the ready hello", async () => {
    const off: Offscreen = {
      async request(message) {
        if (message.kind === "browser") return { json: JSON.stringify(hello("ready")), diagnostics: DIAGNOSTICS }
        return { json: JSON.stringify({ ok: true }), unlockTiming: TIMING }
      },
      async lock() {},
    }
    const vault = new LocalVault(off)
    jest.useFakeTimers()
    try {
      expect(await vault.page({ type: "unlock", passphrase: "right" })).toEqual({ ok: true })
      jest.advanceTimersByTime(1_000)
      await Promise.resolve()
      expect(fake.sessionAccessLevels).toContain("TRUSTED_CONTEXTS" as chrome.storage.AccessLevel)
      expect(fake.session[UNLOCK_TIMING_KEY]).toMatchObject({
        ...TIMING,
        totalMs: expect.any(Number),
        firstPopupMs: 0, requestWaitMs: 0, workerStallMs: 0, durableWaitMs: 0,
        syncPeersTried: 0, syncPeersReached: 0, syncFramesIn: 0, syncFramesOut: 0, syncBytesIn: 0, syncBytesOut: 0,
      })
      expect(fake.session[UNLOCK_TIMING_KEY]).not.toHaveProperty("passphrase")
      expect(fake.local[UNLOCK_TIMING_KEY]).toBeUndefined()
      await vault.reconnectNow()
      vault.popupLoaded(performance.now() - 250)
      jest.advanceTimersByTime(1_000)
      await Promise.resolve()
      expect(fake.session[UNLOCK_TIMING_KEY]).toMatchObject({ ...DIAGNOSTICS, firstPopupMs: expect.any(Number), requestWaitMs: expect.any(Number) })
      expect(await vault.page({ type: "forget", passphrase: "right" })).toEqual({ ok: true })
      await Promise.resolve()
      expect(fake.session[UNLOCK_TIMING_KEY]).toBeUndefined()
    } finally {
      jest.useRealTimers()
    }
  })

  test("a rejected diagnostic write cannot change a successful unlock", async () => {
    const stored = chrome.storage.session.set.bind(chrome.storage.session)
    chrome.storage.session.set = (async (items: Record<string, unknown>) => {
      if (UNLOCK_TIMING_KEY in items) throw new Error("storage unavailable")
      return stored(items)
    }) as typeof chrome.storage.session.set
    const off: Offscreen = {
      request: async (message) => message.kind === "browser"
        ? { json: JSON.stringify(hello("ready")) }
        : { json: JSON.stringify({ ok: true }), unlockTiming: TIMING },
      lock: async () => {},
    }
    jest.useFakeTimers()
    try {
      expect(await new LocalVault(off).page({ type: "unlock", passphrase: "right" })).toEqual({ ok: true })
      jest.advanceTimersByTime(1_000)
      await Promise.resolve()
    } finally {
      jest.useRealTimers()
    }
  })

  test("diagnostic updates coalesce and stop after lock", async () => {
    let writes = 0
    const stored = chrome.storage.session.set.bind(chrome.storage.session)
    chrome.storage.session.set = (async (items: Record<string, unknown>) => {
      if (UNLOCK_TIMING_KEY in items) writes++
      return stored(items)
    }) as typeof chrome.storage.session.set
    const off: Offscreen = {
      request: async (message) => message.kind === "browser"
        ? { json: JSON.stringify(hello("ready")), diagnostics: DIAGNOSTICS }
        : { json: JSON.stringify({ ok: true }), unlockTiming: TIMING },
      lock: async () => {},
    }
    const vault = new LocalVault(off)
    jest.useFakeTimers()
    try {
      await vault.page({ type: "unlock", passphrase: "right" })
      vault.popupLoaded(performance.now() - 100)
      vault.popupLoaded(performance.now() - 200)
      jest.advanceTimersByTime(999)
      expect(writes).toBe(0)
      jest.advanceTimersByTime(1)
      await Promise.resolve()
      expect(writes).toBe(1)
      await Promise.all([vault.reconnectNow(), vault.reconnectNow(), vault.reconnectNow()])
      jest.advanceTimersByTime(1_000)
      await Promise.resolve()
      expect(writes).toBe(2)
      await vault.lock()
      await vault.reconnectNow()
      jest.advanceTimersByTime(2_000)
      await Promise.resolve()
      expect(writes).toBe(2)
    } finally {
      jest.useRealTimers()
    }
  })

  test("erase waits behind a delayed diagnostic write and no queued write can restore it", async () => {
    const delayed = Promise.withResolvers<void>()
    const stored = chrome.storage.session.set.bind(chrome.storage.session)
    let writes = 0
    chrome.storage.session.set = (async (items: Record<string, unknown>) => {
      if (UNLOCK_TIMING_KEY in items) {
        writes++
        await delayed.promise
      }
      return stored(items)
    }) as typeof chrome.storage.session.set
    const off: Offscreen = {
      async request(message) {
        if (message.kind === "browser") return { json: JSON.stringify(hello("ready")), diagnostics: DIAGNOSTICS }
        const type = (JSON.parse(message.json) as { type: string }).type
        return { json: JSON.stringify({ ok: true }), ...(type === "unlock" ? { unlockTiming: TIMING } : {}) }
      },
      lock: async () => {},
    }
    const vault = new LocalVault(off)
    jest.useFakeTimers()
    try {
      await vault.page({ type: "unlock", passphrase: "right" })
      jest.advanceTimersByTime(1_000)
      await Promise.resolve()
      expect(writes).toBe(1)
      vault.popupLoaded(performance.now() - 300)
      jest.advanceTimersByTime(1_000)
      const forgotten = vault.page({ type: "forget", passphrase: "right" })
      delayed.resolve()
      expect(await forgotten).toEqual({ ok: true })
      expect(writes).toBe(1)
      expect(fake.session[UNLOCK_TIMING_KEY]).toBeUndefined()
      expect(fake.session[JOIN_TIMING_KEY]).toBeUndefined()
    } finally {
      jest.useRealTimers()
    }
  })

  test("a completed join keeps only its numeric transfer diagnostic and erase removes it", async () => {
    const off: Offscreen = {
      async request(message) {
        const body = JSON.parse(message.json) as { type: string }
        if (message.kind === "browser") return { json: JSON.stringify(hello("ready")) }
        if (body.type === "join-start") return {
          json: JSON.stringify({ ok: { vault: "Personal", inviter: "Studio", joinBytes: 5_242_880, joinGapMs: 875 } }),
          waitTiming: { totalMs: 61_250, turns: 4 },
        }
        return { json: JSON.stringify({ ok: true }) }
      },
      lock: async () => {},
    }
    const vault = new LocalVault(off)
    jest.useFakeTimers()
    try {
      expect(await vault.page({ type: "join-start", code: "violin-garden-tiger-lamp", name: "Chrome" }, { id: "join", resume: false })).toMatchObject({ ok: { vault: "Personal" } })
      jest.advanceTimersByTime(1_000)
      await Promise.resolve()
      expect(fake.session[JOIN_TIMING_KEY]).toEqual({ totalMs: 61_250, bytesReceived: 5_242_880, waitTurns: 4, longestGapMs: 875 })
      expect(JSON.stringify(fake.session[JOIN_TIMING_KEY])).not.toContain("Studio")
      await vault.page({ type: "forget", passphrase: "right" })
      await Promise.resolve()
      expect(fake.session[JOIN_TIMING_KEY]).toBeUndefined()
    } finally {
      jest.useRealTimers()
    }
  })

  test("the unlock event produces one status render, not a second hello and render", async () => {
    const unlock = Promise.withResolvers<{ ok: boolean }>()
    const asked: VaultRequest[] = []
    const off: Offscreen = {
      async request(message) {
        asked.push(message)
        const answer = message.kind === "browser" ? hello("ready") : await unlock.promise
        return { json: JSON.stringify(answer) }
      },
      async lock() {},
    }
    const vault = new LocalVault(off)
    let renders = 0
    vault.onChange(() => renders++)
    const pending = vault.page({ type: "unlock", passphrase: "right" })
    await settle(1)
    vault.heard("unlocked")
    unlock.resolve({ ok: true })
    expect(await pending).toEqual({ ok: true })
    expect(asked.map(({ json }) => JSON.parse(json).type)).toEqual(["unlock", "hello"])
    expect(renders).toBe(1)
  })

  test("an unlock event after the page response reuses the page's in-flight hello", async () => {
    const unlock = Promise.withResolvers<{ ok: boolean }>()
    const helloReply = Promise.withResolvers<ReturnType<typeof hello>>()
    const asked: VaultRequest[] = []
    const vault = new LocalVault({
      async request(message) {
        asked.push(message)
        return { json: JSON.stringify(message.kind === "browser" ? await helloReply.promise : await unlock.promise) }
      },
      lock: async () => {},
    })
    let renders = 0
    vault.onChange(() => renders++)
    const pending = vault.page({ type: "unlock", passphrase: "right" })
    unlock.resolve({ ok: true })
    await settle(1)
    expect(asked.map(({ json }) => JSON.parse(json).type)).toEqual(["unlock", "hello"])
    vault.heard("unlocked")
    helloReply.resolve(hello("ready"))
    expect(await pending).toEqual({ ok: true })
    expect(asked.map(({ json }) => JSON.parse(json).type)).toEqual(["unlock", "hello"])
    expect(renders).toBe(1)
  })

  test("a second unlock while the first's hello is in flight shares that hello", async () => {
    const helloReply = Promise.withResolvers<ReturnType<typeof hello>>()
    const asked: VaultRequest[] = []
    const vault = new LocalVault({
      async request(message) {
        asked.push(message)
        return { json: JSON.stringify(message.kind === "browser" ? await helloReply.promise : { ok: true }) }
      },
      lock: async () => {},
    })
    let renders = 0
    vault.onChange(() => renders++)
    const first = vault.page({ type: "unlock", passphrase: "right" })
    await settle(1)
    const second = vault.page({ type: "unlock", passphrase: "right" })
    await settle(1)
    vault.heard("unlocked")
    helloReply.resolve(hello("ready"))
    expect(await first).toEqual({ ok: true })
    expect(await second).toEqual({ ok: true })
    expect(asked.map(({ json }) => JSON.parse(json).type)).toEqual(["unlock", "hello", "unlock"])
    expect(renders).toBe(1)
  })

  test("an unlock event after the page timeout still promotes the ready vault", async () => {
    const asked: VaultRequest[] = []
    const vault = new LocalVault({
      request: async (message) => {
        asked.push(message)
        if (message.kind === "browser") return { json: JSON.stringify(hello("ready")) }
        return new Promise(() => {})
      },
      lock: async () => {},
    })
    let renders = 0
    vault.onChange(() => renders++)
    jest.useFakeTimers()
    try {
      const pending = vault.page({ type: "unlock", passphrase: "right" })
      jest.advanceTimersByTime(120_000)
      expect(await pending).toEqual({ error: { code: null, message: "Shuvbolt didn't answer in time." } })
    } finally {
      jest.useRealTimers()
    }
    vault.heard("unlocked")
    await settle()
    expect(asked.map(({ json }) => JSON.parse(json).type)).toEqual(["unlock", "hello"])
    expect(vault.status.state).toBe("ready")
    expect(renders).toBe(1)
  })

  test("an unlock event survives a rejected passphrase-tries write", async () => {
    const set = chrome.storage.session.set.bind(chrome.storage.session)
    chrome.storage.session.set = (async (items: Record<string, unknown>) => {
      if ("deadbolt.passphraseTries" in items) throw new Error("storage unavailable")
      return set(items)
    }) as typeof chrome.storage.session.set
    const unlock = Promise.withResolvers<{ ok: boolean }>()
    const asked: VaultRequest[] = []
    const vault = new LocalVault({
      request: async (message) => {
        asked.push(message)
        return { json: JSON.stringify(message.kind === "browser" ? hello("ready") : await unlock.promise) }
      },
      lock: async () => {},
    })
    let renders = 0
    vault.onChange(() => renders++)
    const pending = vault.page({ type: "unlock", passphrase: "right" })
    await settle(1)
    vault.heard("unlocked")
    unlock.resolve({ ok: true })
    expect(await pending).toEqual({ error: { code: null, message: "storage unavailable" } })
    await settle()
    expect(vault.status.state).toBe("ready")
    expect(asked.map(({ json }) => JSON.parse(json).type)).toEqual(["unlock", "hello"])
    expect(renders).toBe(1)
  })

  test("Record's logs never reach the vault", async () => {
    const { off, asked } = offscreen(() => hello("locked"))
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    const err = await vault.send({ type: "learn-delete", session: "not a session" }).catch((e) => e)
    expect((err as HostError).code).toBe("bad_request")
    expect(asked.map((a) => JSON.parse(a.json).type)).toEqual(["hello"])
  })

  test("wrong passphrases back off after three", async () => {
    let checks = 0
    const { off } = offscreen(
      () => hello("locked"),
      () => {
        checks++
        return { error: { code: "wrong_passphrase", message: "wrong passphrase" } }
      },
    )
    const vault = new LocalVault(off, async () => {})
    for (let i = 0; i < 3; i++) await vault.page({ type: "unlock", passphrase: "nope" })
    const fourth = await vault.page({ type: "unlock", passphrase: "nope" })
    expect(checks).toBe(3)
    expect("error" in fourth && fourth.error.code).toBe("rate_limited")
    expect(backoff(2)).toBe(0)
    expect(backoff(3)).toBe(1000)
    expect(backoff(20)).toBe(60_000)
  })

  const ceremony = { origin: "https://example.com", challenge: "AAECAwQFBgcICQoLDA0ODw", userVerification: "required" } as const
  const create = { ...ceremony, type: "passkey-create" as const, user: { id: "YQ", name: "Ada" }, exclude: [] }
  const get = { ...ceremony, type: "passkey-get" as const, ref: "a".repeat(64) + ":" + "b".repeat(32) }
  const wrong = { code: "wrong_passphrase", message: "wrong passphrase" } as const

  test("unlock and passkey guesses share delays across worker restarts; only a successful check resets them", async () => {
    const { off, asked } = offscreen(
      (body) => {
        if (body.type === "hello") return hello("ready")
        if (body.userVerification !== "discouraged" && body.passphrase === "bad") return { type: "error", ...wrong }
        if (body.passphrase === "invalid request") return { type: "error", code: "bad_request", message: "invalid" }
        const data = { credentialId: "YQ", clientDataJSON: "YQ", authenticatorData: "YQ", verified: body.userVerification !== "discouraged" }
        return body.type === "passkey-create"
          ? { ...data, type: "passkey-created", ref: get.ref, attestationObject: "YQ", publicKey: "YQ" }
          : { ...data, type: "passkey-assertion", signature: "YQ", userHandle: "YQ" }
      },
      (body) => body.passphrase === "bad"
        ? { error: { code: "wrong_passphrase", message: "wrong passphrase" } }
        : { ok: body.passphrase === "right" },
    )
    const clock = spyOn(Date, "now").mockReturnValue(10_000)
    try {
      const vault = new LocalVault(off)
      const unlock = { type: "unlock", passphrase: "right" }
      expect(await vault.page({ ...unlock, passphrase: "bad" })).toEqual({ error: wrong })
      expect(fake.session["deadbolt.passphraseTries"]).toEqual({ fails: 1, at: 10_000 })
      await expect(vault.send({ ...create, passphrase: "bad" })).rejects.toMatchObject(wrong)
      expect(fake.session["deadbolt.passphraseTries"]).toEqual({ fails: 2, at: 10_000 })
      await vault.page({ ...unlock, passphrase: "already open" })
      await expect(vault.send({ ...get, passphrase: "invalid request" })).rejects.toMatchObject({ code: "bad_request" })
      await expect(vault.send({ ...get, passphrase: "bad", freshVerification: true })).rejects.toMatchObject(wrong)

      const restarted = new LocalVault(off)
      expect(await restarted.send(get)).toMatchObject({ verified: true }) // grace
      expect(await restarted.send({ ...create, userVerification: "discouraged", passphrase: "bad" })).toMatchObject({ verified: false })
      clock.mockReturnValue(10_999)
      const count = asked.length
      const limited = { code: "rate_limited" }
      expect(await restarted.page(unlock)).toMatchObject({ error: limited })
      await expect(restarted.send({ ...create, passphrase: "right" })).rejects.toMatchObject(limited)
      await expect(restarted.send({ ...get, passphrase: "right" })).rejects.toMatchObject(limited)
      expect(asked).toHaveLength(count)

      clock.mockReturnValue(11_000)
      await expect(restarted.send({ ...get, passphrase: "bad" })).rejects.toMatchObject(wrong)
      clock.mockReturnValue(12_999)
      expect(await restarted.page(unlock)).toMatchObject({ error: limited })
      clock.mockReturnValue(13_000)
      await restarted.send({ ...create, passphrase: "right" })
      for (const request of [get, unlock]) {
        await expect(restarted.send({ ...create, passphrase: "bad" })).rejects.toMatchObject(wrong)
        expect(fake.session["deadbolt.passphraseTries"]).toMatchObject({ fails: 1 })
        if (request.type === "unlock") await restarted.page(request)
        else await restarted.send({ ...get, passphrase: "right" })
        expect(fake.session["deadbolt.passphraseTries"]).toMatchObject({ fails: 0 })
      }
    } finally {
      clock.mockRestore()
    }
  })

  test("an in-flight check keeps its turn and counts the answer even if the prompt closes", async () => {
    const pending = Promise.withResolvers<VaultResponse>()
    const sent = Promise.withResolvers<void>()
    const vault = new LocalVault({ request: () => { sent.resolve(); return pending.promise }, lock: async () => {} })
    const stop = new AbortController()
    const attempt = vault.send({ ...get, passphrase: "bad" }, { signal: stop.signal })
    await sent.promise
    stop.abort()
    await expect(attempt).rejects.toMatchObject({ code: "cancelled" })
    expect(await vault.page({ type: "unlock", passphrase: "right" })).toMatchObject({ error: { code: "rate_limited" } })
    pending.resolve({ json: JSON.stringify({ type: "error", ...wrong }) })
    await settle(1)
    expect(fake.session["deadbolt.passphraseTries"]).toMatchObject({ fails: 1 })
  })

  test("Lock ends the vault's worker", async () => {
    const { off, locks } = offscreen(() => hello("ready"))
    const vault = new LocalVault(off, async () => {})
    await vault.connect()
    await vault.lock()
    expect(locks()).toBe(1)
    expect(vault.status.state).toBe("locked")
  })
})

describe("auto-lock", () => {
  test("screen lock clears grace without counting use, or locks if opted in or clear fails", async () => {
    let idleChanged!: (state: "idle" | "locked") => void
    Object.assign(chrome, {
      alarms: { create: async () => {}, onAlarm: { addListener: () => {} } },
      idle: { onStateChanged: { addListener: (listener: typeof idleChanged) => { idleChanged = listener } } },
    })
    let error: "locked" | "not-initialized" | null | undefined
    const { off, locks, asked } = offscreen(() => hello("ready"), () =>
      error === undefined ? { ok: null } : { error: { code: error, message: "couldn't clear the window" } },
    )
    const vault = new LocalVault(off)
    const locker = new AutoLocker(() => vault.lock(), () => vault.clearPasskeyGrace())
    vault.used = () => locker.used()
    locker.listen()
    fake.local[LOCK_KEY] = { idleMinutes: 15, withSystem: false }
    idleChanged("idle")
    idleChanged("locked")
    await settle(2)
    expect(asked.map(({ json }) => JSON.parse(json))).toEqual([{ type: "clear-passkey-grace" }])
    expect(locks()).toBe(0)
    expect(fake.session).toEqual({})
    for (const code of ["locked", "not-initialized"] as const) {
      error = code
      idleChanged("locked")
      await settle(2)
      expect(locks()).toBe(0)
      expect(fake.session).toEqual({})
    }
    error = null
    idleChanged("locked")
    await settle(2)
    expect(locks()).toBe(1)
    fake.local[LOCK_KEY] = { idleMinutes: 15, withSystem: true }
    idleChanged("locked")
    await settle(2)
    expect(locks()).toBe(2)
    expect(asked).toHaveLength(4)
  })

  test("locks once the chosen minutes have gone unused, never with none chosen", () => {
    const now = 10 * 60 * 60_000
    expect(idleOver({ idleMinutes: 15, withSystem: true }, now - 14 * 60_000, now)).toBe(false)
    expect(idleOver({ idleMinutes: 15, withSystem: true }, now - 15 * 60_000, now)).toBe(true)
    expect(idleOver({ idleMinutes: 0, withSystem: true }, 0, now)).toBe(false)
    expect(idleOver({ idleMinutes: 5, withSystem: true }, undefined, now)).toBe(false)
  })

  test("a setting it doesn't know falls back to the default", () => {
    expect(cleanAutoLock({ idleMinutes: 7, withSystem: "yes" })).toEqual(DEFAULT_AUTO_LOCK)
    expect(cleanAutoLock({ idleMinutes: 60, withSystem: false })).toEqual({ idleMinutes: 60, withSystem: false })
    expect(cleanAutoLock(null)).toEqual(DEFAULT_AUTO_LOCK)
    void fake
  })
})

test("Settings loads grace, disables it while saving, and restores the stored choice after an error", async () => {
  let seconds = 60
  let reads = 0
  fake.runtimeAnswer = (message) => {
    const { type, request } = message as { type: string; request: { type: string; seconds: number } }
    if (type === "db:auto-lock") return DEFAULT_AUTO_LOCK
    if (request.type === "passkey-grace") {
      reads++
      return { ok: { seconds } }
    }
    if (request.seconds === 900) return { error: { code: null, message: "couldn't save" } }
    seconds = request.seconds
    return { ok: { seconds } }
  }
  const pane = document.createElement("div")
  await new Settings(pane).render()
  const select = pane.querySelector<HTMLSelectElement>("#passkey-grace-help")?.previousElementSibling?.querySelector("select")
  expect(select?.labels?.[0]?.querySelector(".name")?.textContent).toBe("Passkey verification grace")
  expect([...select!.options].filter((o) => !o.disabled).map((o) => o.text)).toEqual(["Off", "1 min", "5 min", "15 min", "1 h"])
  expect(select!.value).toBe("60")
  for (const value of ["300", "900"]) {
    select!.value = value
    select!.dispatchEvent(new Event("change"))
    expect(select!.disabled).toBe(true)
    await settle(2)
    expect(select!.disabled).toBe(false)
    expect(select!.value).toBe("300")
  }
  expect(seconds).toBe(300)
  expect(reads).toBe(2)
  expect(pane.querySelector(".note.danger:not([hidden])")?.textContent).toContain("Couldn’t save")
})

test("Settings shows the last unlock as numbers only, including worker stages and store shape", async () => {
  fake.session[UNLOCK_TIMING_KEY] = { ...TIMING, totalMs: 621 }
  fake.session[JOIN_TIMING_KEY] = JOIN_TIMING
  fake.runtimeAnswer = (message) => {
    const { type, request } = message as { type: string; request: { type: string } }
    if (type === "db:auto-lock") return DEFAULT_AUTO_LOCK
    if (request.type === "passkey-grace") return { ok: { seconds: 0 } }
    return { ok: null }
  }
  const pane = document.createElement("div")
  await new Settings(pane).render()
  const text = pane.querySelector(".unlock-timing")?.textContent ?? ""
  expect(text).toContain("621 ms total · 7.0 MB store · 4071 chunks")
  expect(text).toContain("Argon2 119 ms · local 1 ms · engine 437 ms")
  expect(text).toContain("Worker started earlier · 50 ms")
  expect(text).toContain("WAL 6.9 MB · pack 0 KB")
  expect(text).toContain("First popup 820 ms · longest request 210 ms · worker stall 70 ms · durable wait 35 ms")
  expect(text).toContain("Sync 2/5 peers · in 12 frames / 23 KB · out 7 frames / 8 KB")
  expect(text).not.toMatch(/[a-f0-9]{32}/)
  const join = pane.querySelector(".join-timing")?.textContent ?? ""
  expect(join).toContain("61250 ms total · 5.0 MB received · 4 wait turns")
  expect(join).toContain("Longest gap without bytes 875 ms")
})

test("Settings tolerates a rejected diagnostic read and rejects every invalid number", async () => {
  fake.runtimeAnswer = (message) => {
    const { type, request } = message as { type: string; request: { type: string } }
    if (type === "db:auto-lock") return DEFAULT_AUTO_LOCK
    if (request.type === "passkey-grace") return { ok: { seconds: 0 } }
    return { ok: null }
  }
  const get = chrome.storage.session.get.bind(chrome.storage.session)
  chrome.storage.session.get = (async (key?: unknown) => {
    if (Array.isArray(key) && key.includes(UNLOCK_TIMING_KEY)) throw new Error("storage unavailable")
    return get(key as string)
  }) as typeof chrome.storage.session.get
  const unavailable = document.createElement("div")
  await new Settings(unavailable).render()
  expect(unavailable.querySelector(".unlock-timing")).toBeNull()
  chrome.storage.session.get = get

  for (const field of Object.keys({ ...TIMING, totalMs: 621 })) {
    fake.session[UNLOCK_TIMING_KEY] = { ...TIMING, totalMs: 621, [field]: -1 }
    const pane = document.createElement("div")
    await new Settings(pane).render()
    expect(pane.querySelector(".unlock-timing"), field).toBeNull()
  }
  for (const invalid of [Number.NaN, Number.POSITIVE_INFINITY]) {
    fake.session[UNLOCK_TIMING_KEY] = { ...TIMING, totalMs: invalid }
    const pane = document.createElement("div")
    await new Settings(pane).render()
    expect(pane.querySelector(".unlock-timing")).toBeNull()
  }
  for (const field of Object.keys(JOIN_TIMING)) {
    fake.session[UNLOCK_TIMING_KEY] = { ...TIMING, totalMs: 621 }
    fake.session[JOIN_TIMING_KEY] = { ...JOIN_TIMING, [field]: -1 }
    const pane = document.createElement("div")
    await new Settings(pane).render()
    expect(pane.querySelector(".join-timing"), field).toBeNull()
  }
})

describe("Waits", () => {
  const join = JSON.stringify({ type: "join-start", code: "violin-garden-tiger-lamp", name: "Chrome" })
  const addWait = JSON.stringify({ type: "device-add-wait" })

  test("a wait is asked in turns: pending while it runs, rejoined by id and never started twice, then its answer", async () => {
    const started: string[] = []
    let answer!: (response: VaultResponse) => void
    const waits = new Waits((json) => (started.push(json), new Promise((r) => (answer = r))))
    jest.useFakeTimers()
    try {
      // Seven minutes of turns: longer than any one request through the service worker may run.
      for (let turn = 0; turn < 21; turn++) {
        const reply = waits.turn({ id: "w1", resume: turn > 0 }, join)
        jest.advanceTimersByTime(WAIT_MS)
        expect(await reply).toEqual({ pending: true })
      }
      const last = waits.turn({ id: "w1", resume: true }, join)
      answer({ json: "{\"ok\":null}" })
      expect(await last).toEqual({ json: "{\"ok\":null}", waitTiming: { totalMs: 21 * WAIT_MS, turns: 22 } })
      expect(started).toEqual([join])
      // Answered: a fresh attempt starts a new wait.
      void waits.turn({ id: "w2", resume: false }, join)
      expect(started).toHaveLength(2)
    } finally {
      jest.useRealTimers()
    }
  })

  test("a fresh device-add-wait right after an abandoned one settles never receives its cached cancellation", async () => {
    const answers: Array<(response: VaultResponse) => void> = []
    const waits = new Waits(() => new Promise((r) => answers.push(r)))
    jest.useFakeTimers()
    try {
      const first = waits.turn({ id: "add-1", resume: false }, addWait)
      jest.advanceTimersByTime(WAIT_MS)
      expect(await first).toEqual({ pending: true })
      // Abandoned wait settles within WAIT_MS, leaving its answer cached under add-1.
      answers[0]({ json: JSON.stringify({ error: { code: null, message: "cancelled" } }) })
      await Promise.resolve()
      // Immediately start a fresh attempt (same JSON, new id) before WAIT_MS elapses.
      const next = waits.turn({ id: "add-2", resume: false }, addWait)
      expect(answers).toHaveLength(2)
      answers[1]({ json: JSON.stringify({ ok: { id: "dev-2", name: "Studio" } }) })
      expect(await next).toEqual({ json: JSON.stringify({ ok: { id: "dev-2", name: "Studio" } }), waitTiming: { totalMs: 0, turns: 1 } })
    } finally {
      jest.useRealTimers()
    }
  })

  test("a continuation after expiry or worker clear returns lost and never calls start twice", async () => {
    const answers: Array<(response: VaultResponse) => void> = []
    const waits = new Waits(() => new Promise((r) => answers.push(r)))
    jest.useFakeTimers()
    try {
      const first = waits.turn({ id: "w1", resume: false }, join)
      jest.advanceTimersByTime(WAIT_MS)
      expect(await first).toEqual({ pending: true })
      // Wait settles, and nobody comes back before the retention window elapses.
      answers[0]({ json: "{\"ok\":null}" })
      await Promise.resolve()
      jest.advanceTimersByTime(WAIT_MS)
      expect(await waits.turn({ id: "w1", resume: true }, join)).toEqual({ lost: true })
      expect(answers).toHaveLength(1)

      // Worker clear also makes continuations return lost without restarting.
      const second = waits.turn({ id: "w2", resume: false }, join)
      jest.advanceTimersByTime(WAIT_MS)
      expect(await second).toEqual({ pending: true })
      waits.clear()
      expect(await waits.turn({ id: "w2", resume: true }, join)).toEqual({ lost: true })
      expect(answers).toHaveLength(2)
    } finally {
      jest.useRealTimers()
    }
  })
})
