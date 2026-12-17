import { beforeEach, describe, expect, test } from "bun:test"
import { mock } from "node:test"
import { Autofill } from "../src/bg/autofill"
import { HostError } from "../src/bg/backend"
import { Host } from "../src/bg/host"
import { parseOptions, Passkeys, rpIdFor } from "../src/bg/passkeys"
import { initPasskeyChannel } from "../src/content/passkeys"
import { clientExtensions, serializeCreate, serializeGet } from "../src/passkey-options"
import type { HookReply, PasskeyChoice, PasskeyPrompt, ToBackground } from "../src/messages"
import { parseHostMessage, PROTOCOL, type BrowserLogin, type RequestBody as Request } from "../src/protocol"
import { passkeyCard, passkeyFocus } from "../src/ui/passkey"
import { ACCOUNTS, fakeHost, ID, installChrome, menuSender, pageSender, POPUP_URL, settle, type FakeChrome } from "./chrome"

const REF = `${"a".repeat(64)}:${"7".repeat(32)}`
const OTHER = `${"a".repeat(64)}:${"8".repeat(32)}`
const CHALLENGE = "AAECAwQFBgcICQoLDA0ODw"
const tick = () => new Promise((r) => setTimeout(r, 0))

describe("rpIdFor", () => {
  const at = (url: string, rp?: string) => rpIdFor(new URL(url), rp)

  test("the host, or a parent on the same site", () => {
    expect(at("https://login.example.com")).toBe("login.example.com")
    expect(at("https://login.example.com", "example.com")).toBe("example.com")
    expect(at("https://login.example.com", "LOGIN.Example.com")).toBe("login.example.com")
    expect(at("https://a.b.example.co.uk", "example.co.uk")).toBe("example.co.uk")
    expect(at("http://localhost:3000")).toBe("localhost")
  })

  test("never a public suffix, the private section included", () => {
    expect(at("https://example.com", "com")).toBeNull()
    expect(at("https://example.co.uk", "co.uk")).toBeNull()
    expect(at("https://alice.github.io", "github.io")).toBeNull()
    expect(at("https://github.io")).toBeNull()
  })

  test("never a single label that isn't localhost, or a parent of an IP literal", () => {
    expect(at("https://intranet")).toBeNull()
    expect(at("https://intranet", "intranet")).toBeNull()
    expect(at("http://127.0.0.1:3000", "0.0.1")).toBeNull()
  })

  test("never another site, a lookalike, an IP or an insecure page", () => {
    expect(at("https://example.com", "evil.com")).toBeNull()
    expect(at("https://example.com", "login.example.com")).toBeNull()
    expect(at("https://evilexample.com", "example.com")).toBeNull()
    expect(at("https://example.com", "example.com.")).toBeNull()
    expect(at("https://example.com", "")).toBeNull()
    expect(at("https://192.168.1.10")).toBeNull()
    expect(at("http://example.com")).toBeNull()
  })
})

describe("parseOptions", () => {
  test("keeps what the daemon needs and refuses what the browser should", () => {
    expect(parseOptions("get", { challenge: CHALLENGE, allow: ["AQ"], userVerification: "nonsense", timeout: 1 })).toEqual({
      kind: "get",
      challenge: CHALLENGE,
      rpId: undefined,
      allow: ["AQ"],
      userVerification: "preferred",
      mediation: undefined,
      timeout: 60_000,
      hasUnsupportedExtensions: false,
    })
    expect(parseOptions("get", { challenge: "" })).toBeNull()
    expect(parseOptions("get", { challenge: CHALLENGE, rpId: 3 })).toBeNull()
    expect(parseOptions("create", { challenge: CHALLENGE, user: { id: "a".repeat(87), name: "alex" } })).toBeNull()
    expect(parseOptions("create", { challenge: CHALLENGE, user: { name: "alex" } })).toBeNull()
  })

  test("a credential list is whole or the browser's: never cut short or filtered", () => {
    const many = Array.from({ length: 65 }, (_, i) => `AQ${i}`)
    for (const list of [["AQ", 5], ["AQ", "not base64!"], ["AQ", null], many, "AQ", {}, null]) {
      expect(parseOptions("get", { challenge: CHALLENGE, allow: list })).toBeNull()
      expect(parseOptions("create", { challenge: CHALLENGE, user: { id: "YWxleA", name: "alex" }, exclude: list })).toBeNull()
    }
    expect(parseOptions("get", { challenge: CHALLENGE, allow: many.slice(0, 64) })).toMatchObject({ allow: many.slice(0, 64) })
    expect(parseOptions("get", { challenge: CHALLENGE })).toMatchObject({ allow: [] })
  })

  test("a challenge one byte over 64 KiB falls back before contacting the host", async () => {
    const options = serializeGet({ publicKey: { challenge: new Uint8Array(64 * 1024 + 1) } })
    expect(options.challenge).toHaveLength(87_383)
    expect(parseOptions("get", options)).toBeNull()
    expect(await call("get", pageSender(), 1, options)).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("so is the algorithm list: none read means the browser's, never any algorithm", () => {
    const at = (algorithms: unknown) => parseOptions("create", { challenge: CHALLENGE, user: { id: "YWxleA", name: "alex" }, exclude: [], algorithms })
    for (const list of [[null], [-7, null], ["-7"], undefined, null, {}, Array(65).fill(-7)]) expect(at(list)).toBeNull()
    expect(at([])).toMatchObject({ algorithms: [] })
    expect(at([-257, -7])).toMatchObject({ algorithms: [-257, -7] })
  })
})

const b64 = (text: string) => btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
/** Client data as the daemon builds it (crates/cli/src/webauthn.rs). */
const clientData = (type: string, origin: string, crossOrigin = false, challenge = CHALLENGE) => b64(JSON.stringify({ type, challenge, origin, crossOrigin }))
const GET_DATA = clientData("webauthn.get", "https://www.example.com")

/** Something to wait on until released. */
function gate() {
  let open = () => {}
  const wait = new Promise<void>((resolve) => (open = resolve))
  return { wait, open }
}

/** The vault passphrase the fake host checks, when only it can verify. */
const PASSPHRASE = "correct horse"

/** A host with one passkey (`REF`, credential "Y3JlZA") for example.com. */
function passkeyHost(canVerify = false, canVerifyPassphrase = false) {
  const requests: Request[] = []
  let ceremony: { resolve: () => void; reject: (e: Error) => void } | null = null
  let hold = false
  const gates: { connect?: Promise<void>; list?: Promise<void> } = {}
  /** `logins`: how many logins the site has; `passkeys`: whether it has the passkey. */
  const answers: { crossOrigin?: boolean; wrongChallenge?: boolean; lostReport?: boolean; createError?: HostError; logins?: number; passkeys?: boolean; verified?: boolean } = {}
  const host = {
    status: { state: "ready", version: "0.0.0" },
    capabilities: ["list", "fill", "check", "save", "passkeys"],
    connect: async () => void (await gates.connect),
    send: async (req: Request, { onId }: { onId?: (id: number) => void } = {}) => {
      requests.push(req)
      onId?.(40 + requests.length)
      if ((req.type === "passkey-create" || req.type === "passkey-get" || req.type === "passkey-redeem") && hold)
        await new Promise<void>((resolve, reject) => (ceremony = { resolve, reject }))
      switch (req.type) {
        case "passkey-list":
          await gates.list
          if (req.rpId === "elsewhere.com") throw new HostError("domain_mismatch", "no")
          return { type: "passkeys", rpId: req.rpId ?? "www.example.com", canVerify, canVerifyPassphrase, verified: answers.verified, passkeys: answers.passkeys === false ? [] : [{ ref: REF, vault: "Personal", credentialId: "Y3JlZA", username: "alex", verified: answers.verified }] }
        case "list":
          return { type: "list", site: "example.com", accounts: Array.from({ length: answers.logins ?? 0 }, (_, i) => ({ ref: `${"b".repeat(64)}:${i}`, username: "alex", hasPassword: true })) }
        case "passkey-create":
          if (answers.createError) throw answers.createError
          // Without Touch ID, only the vault's passphrase verifies.
          if (!answers.verified && canVerifyPassphrase && !canVerify && req.passphrase !== PASSPHRASE) throw new HostError("wrong_passphrase", "wrong passphrase")
          return { type: "passkey-created", ref: OTHER, credentialId: "bmV3", clientDataJSON: clientData("webauthn.create", req.origin, answers.crossOrigin), attestationObject: "YW8", authenticatorData: "YWQ", publicKey: "cGs", verified: !!req.passphrase }
        case "passkey-get":
          if (!answers.verified && canVerifyPassphrase && !canVerify && req.passphrase !== PASSPHRASE) throw new HostError("wrong_passphrase", "wrong passphrase")
          return { type: "passkey-assertion", credentialId: "Y3JlZA", clientDataJSON: clientData("webauthn.get", req.origin, answers.crossOrigin), authenticatorData: "YWQ", signature: "c2ln", userHandle: "YWxleA", verified: !!req.passphrase }
        case "passkey-redeem":
          return { type: "passkey-assertion", credentialId: "Y3JlZA", clientDataJSON: clientData("webauthn.get", req.pin.origin, false, answers.wrongChallenge ? "AQ" : req.options.challenge), authenticatorData: "YWQ", signature: "c2ln", userHandle: "YWxleA", verified: true }
        case "login-report":
          if (answers.lostReport) throw new HostError("timeout", "lost acknowledgement")
          return { type: "login-report" }
        case "passkey-cancel":
          ceremony?.reject(new HostError("cancelled", "cancelled"))
          return { type: "passkey-cancelled", found: !!ceremony }
      }
      throw new Error(`unexpected ${req.type}`)
    },
  }
  return {
    host: host as unknown as Host,
    requests,
    /** Ceremonies wait until `release`. */
    hold: () => void (hold = true),
    release: () => ceremony?.resolve(),
    gates,
    answers,
  }
}

let fake: FakeChrome
let h: ReturnType<typeof passkeyHost>
let passkeys: Passkeys
let opened: number[]

beforeEach(() => {
  fake = installChrome()
  fake.frames["1:3"] = { url: "https://www.example.com/frame", documentId: "frame-doc", parentFrameId: 0 }
  fake.frames["1:4"] = { url: "https://ads.example.net/frame", documentId: "ads-doc", parentFrameId: 0 }
  h = passkeyHost()
  opened = []
  passkeys = new Passkeys(h.host, { openPopup: async (tabId) => void opened.push(tabId) })
})

const call = (kind: "get" | "create", sender: chrome.runtime.MessageSender, request: number, options: unknown, allowed: unknown = true) => passkeys.request(kind, sender, request, options, allowed)
const create = (over: Record<string, unknown> = {}) => ({ challenge: CHALLENGE, user: { id: "YWxleA", name: "alex" }, algorithms: [-7, -257], exclude: [], ...over })
const get = (over: Record<string, unknown> = {}) => ({ challenge: CHALLENGE, allow: [], ...over })
const kinds = () => h.requests.map((r) => r.type)

/** Waits for the tab's popup prompt to show. */
async function prompted(tabId = 1): Promise<PasskeyPrompt> {
  for (let i = 0; i < 50; i++) {
    const p = passkeys.prompt(tabId)
    if (p) return p
    await tick()
  }
  throw new Error("no prompt")
}

describe("frames", () => {
  test("a sandboxed or opaque frame is refused before the host hears of it", async () => {
    const reply = await call("get", pageSender({ origin: "null" }), 1, get())
    expect(reply).toEqual({ error: { name: "NotAllowedError", message: expect.any(String) } })
    expect(h.requests).toEqual([])
  })

  test("a frame on another origin than the top page gets the browser's own flow", async () => {
    expect(await call("get", pageSender({ frameId: 4, url: "https://ads.example.net/frame", origin: "https://ads.example.net", documentId: "ads-doc" }), 1, get())).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("a frame with another origin anywhere above it gets the browser's own flow", async () => {
    // www.example.com inside ads.example.net inside www.example.com: the top
    // page matches, but WebAuthn calls this cross-origin.
    fake.frames["1:6"] = { url: "https://www.example.com/inner", documentId: "inner-doc", parentFrameId: 4 }
    const sender = pageSender({ frameId: 6, url: "https://www.example.com/inner", documentId: "inner-doc" })
    expect(await call("get", sender, 1, get())).toEqual({ fallback: true })
    expect(await call("create", sender, 2, create())).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test("a frame the browser's record can't place gets the browser's own flow", async () => {
    fake.frames["1:7"] = { url: "https://www.example.com/lost", documentId: "lost-doc", parentFrameId: 99 }
    expect(await call("get", pageSender({ frameId: 7, documentId: "lost-doc" }), 1, get())).toEqual({ fallback: true })
    // A document that's no longer its frame's.
    expect(await call("get", pageSender({ frameId: 3, documentId: "old-frame-doc" }), 2, get())).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("a same-origin frame is Shuvbolt's", async () => {
    const reply = call("create", pageSender({ frameId: 3, url: "https://www.example.com/frame", documentId: "frame-doc" }), 1, create())
    await passkeys.choose(1, (await prompted()).id, { action: "save" })
    expect(await reply).toMatchObject({ credential: { credentialId: "bmV3" } })
  })

  test("where the frame's Permissions Policy doesn't allow the call, the browser's own flow", async () => {
    expect(await call("get", pageSender(), 1, get(), false)).toEqual({ fallback: true })
    expect(await call("create", pageSender(), 2, create(), null)).toEqual({ fallback: true })
    expect(await call("create", pageSender(), 3, create(), "yes")).toEqual({ fallback: true })
    expect(await passkeys.handle({ type: "pk:get", request: 4, options: get() } as unknown as ToBackground, pageSender())).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("what the page gets is for its own origin, never cross-origin", async () => {
    h.answers.crossOrigin = true
    const reply = call("create", pageSender(), 1, create())
    await passkeys.choose(1, (await prompted()).id, { action: "save" })
    expect(await reply).toMatchObject({ error: { name: "NotAllowedError" } })
  })

  test("the origin sent is the browser's, never the page's", async () => {
    const reply = call("create", pageSender(), 1, create({ origin: "https://evil.com", rpId: "example.com" }))
    await passkeys.choose(1, (await prompted()).id, { action: "save" })
    expect(await reply).toMatchObject({ credential: { credentialId: "bmV3" } })
    const made = h.requests.find((r) => r.type === "passkey-create")
    expect(made).toMatchObject({ origin: "https://www.example.com", rpId: "example.com", challenge: CHALLENGE, user: { id: "YWxleA", name: "alex" } })
  })
})

describe("rpId", () => {
  test("another site's rpId is a SecurityError, with nothing asked", async () => {
    expect(await call("create", pageSender(), 1, create({ rpId: "evil.com" }))).toEqual({ error: { name: "SecurityError", message: expect.any(String) } })
    expect(await call("get", pageSender(), 2, get({ rpId: "com" }))).toEqual({ error: { name: "SecurityError", message: expect.any(String) } })
    expect(h.requests).toEqual([])
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test("the daemon's refusal is a SecurityError too", async () => {
    // A rule the extension's copy might miss still stops at the daemon.
    fake.frames["1:0"] = { url: "https://www.elsewhere.com/", documentId: "top-doc" }
    const sender = pageSender({ url: "https://www.elsewhere.com/", origin: "https://www.elsewhere.com" })
    expect(await call("get", sender, 1, get({ rpId: "elsewhere.com" }))).toEqual({ error: { name: "SecurityError", message: expect.any(String) } })
  })
})

describe("client extensions", () => {
  test("a call asking for outputs Deadbolt doesn't make is the browser's, before anything is asked", async () => {
    expect(await call("get", pageSender(), 1, get({ hasUnsupportedExtensions: true }))).toEqual({ fallback: true })
    expect(await call("create", pageSender(), 2, create({ hasUnsupportedExtensions: true }))).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
    expect(passkeys.prompt(1)).toBeUndefined()
  })
})

describe("origins Deadbolt has no relying party id for", () => {
  /** A call from the top page at `url`, for `rpId` when given. */
  const at = (url: string, rpId?: string) => {
    fake.frames["1:0"] = { url, documentId: "top-doc" }
    return call("get", pageSender({ url, origin: new URL(url).origin }), 1, get(rpId === undefined ? {} : { rpId }))
  }

  test("an IP literal is the browser's, its rpId left out or its own host", async () => {
    expect(await at("http://127.0.0.1:3000/")).toEqual({ fallback: true })
    expect(await at("http://127.0.0.1:3000/", "127.0.0.1")).toEqual({ fallback: true })
    expect(await at("http://[::1]:3000/", "[::1]")).toEqual({ fallback: true })
    expect(await at("https://192.168.1.10/")).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("a single label that isn't localhost is too, as the daemon has no site for it", async () => {
    expect(await at("https://intranet/")).toEqual({ fallback: true })
    expect(await at("https://intranet/", "intranet")).toEqual({ fallback: true })
    // Another site's rpId on one is still a SecurityError.
    expect(await at("https://intranet/", "example.com")).toEqual({ error: { name: "SecurityError", message: expect.any(String) } })
    expect(h.requests).toEqual([])
  })

  test("an IP literal's own host's labels never name it", async () => {
    // 0.0.1 is a suffix of 127.0.0.1 as a string, but no parent domain of it.
    expect(await at("http://127.0.0.1:3000/", "0.0.1")).toEqual({ error: { name: "SecurityError", message: expect.any(String) } })
    expect(h.requests).toEqual([])
  })

  test("a host with no site of its own is too", async () => {
    expect(await at("https://github.io/")).toEqual({ fallback: true })
    expect(await at("https://github.io/", "github.io")).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("a .test dev server is Deadbolt's own, not a SecurityError", async () => {
    // Nothing the site allows: the listing runs and the browser gets the call.
    fake.frames["1:0"] = { url: "http://app.test:3000/login", documentId: "top-doc" }
    expect(await call("get", pageSender({ url: "http://app.test:3000/login", origin: "http://app.test:3000" }), 1, get({ rpId: "app.test", allow: ["b3RoZXI"] }))).toEqual({ fallback: true })
    expect(kinds()).toEqual(["passkey-list"])
  })

  test("another site's rpId on one of those origins is still a SecurityError", async () => {
    expect(await at("http://127.0.0.1:3000/", "evil.com")).toEqual({ error: { name: "SecurityError", message: expect.any(String) } })
    expect(await at("https://github.io/", "example.com")).toEqual({ error: { name: "SecurityError", message: expect.any(String) } })
    expect(h.requests).toEqual([])
  })
})

describe("host", () => {
  test("a host that doesn't do passkeys leaves them to the browser", async () => {
    h.host.capabilities = ["list", "fill", "check", "save"]
    expect(await call("get", pageSender(), 1, get())).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })
})

describe("registration", () => {
  test("a site that doesn't take ES256 gets the browser's flow", async () => {
    expect(await call("create", pageSender(), 1, create({ algorithms: [-257, -8] }))).toEqual({ fallback: true })
    expect(await call("create", pageSender(), 2, create({ attachment: "cross-platform" }))).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("falls back to the popup, and Cancel or Use another device store nothing", async () => {
    fake.answer = () => false
    const first = call("create", pageSender(), 1, create())
    const prompt = await prompted()
    expect(prompt).toMatchObject({ kind: "create", rpId: "www.example.com", username: "alex", registered: false, verify: false })
    await tick() // The in-page surface failed to load; the toolbar is the fallback.
    expect(opened).toEqual([1])
    expect(fake.badges[1]).toBe("1")
    await passkeys.choose(1, prompt.id, { action: "cancel" })
    expect(await first).toEqual({ error: { name: "NotAllowedError", message: expect.any(String) } })
    expect(fake.badges[1]).toBe("")

    const second = call("create", pageSender(), 2, create())
    await passkeys.choose(1, (await prompted()).id, { action: "fallback" })
    expect(await second).toEqual({ fallback: true })
    expect(kinds()).toEqual(["passkey-list", "passkey-list"])
  })

  test("only the prompt shown is answered", async () => {
    const reply = call("create", pageSender(), 1, create())
    const prompt = await prompted()
    expect(await passkeys.choose(1, "other", { action: "save" })).toEqual({ ok: false })
    expect(await passkeys.choose(2, prompt.id, { action: "save" })).toEqual({ ok: false })
    expect(await passkeys.choose(1, prompt.id, { action: "use", ref: "junk" })).toEqual({ ok: false })
    expect(await passkeys.handle({ type: "pk:popup-choose", tabId: 1, id: prompt.id, choice: { action: "save" } }, pageSender())).toEqual({ ok: false })
    expect(await passkeys.handle({ type: "pk:popup-choose", tabId: 1, id: prompt.id, choice: { action: "save" } }, { id: ID, url: POPUP_URL })).toEqual({ ok: true })
    expect(await reply).toMatchObject({ credential: { credentialId: "bmV3" } })
  })

  test("a passkey the site excluded is already saved: InvalidStateError", async () => {
    const reply = call("create", pageSender(), 1, create({ exclude: ["Y3JlZA"] }))
    const prompt = await prompted()
    expect(prompt).toMatchObject({ registered: true })
    await passkeys.choose(1, prompt.id, { action: "save" })
    expect(await reply).toEqual({ error: { name: "InvalidStateError", message: expect.any(String) } })
    expect(kinds()).toEqual(["passkey-list"])
  })

  test("an algorithm list Shuvbolt can't read whole is the browser's", async () => {
    expect(await call("create", pageSender(), 1, create({ algorithms: [-7, null] }))).toEqual({ fallback: true })
    expect(await call("create", pageSender(), 2, create({ algorithms: undefined }))).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("an excluded passkey saved while the user was asked is still InvalidStateError", async () => {
    h.answers.createError = new HostError("exists", "this site already has a passkey here")
    const reply = call("create", pageSender(), 1, create({ exclude: ["bmV3"] }))
    await passkeys.choose(1, (await prompted()).id, { action: "save" })
    expect(await reply).toEqual({ error: { name: "InvalidStateError", message: expect.any(String) } })
  })

  test("required verification without Touch ID is the browser's", async () => {
    expect(await call("create", pageSender(), 1, create({ userVerification: "required" }))).toEqual({ fallback: true })
    expect(kinds()).toEqual(["passkey-list"])
  })
})

describe("sign-in", () => {
  test("modal: the popup lists the site's passkeys and signs with the one picked", async () => {
    const reply = call("get", pageSender(), 1, get({ rpId: "example.com", userVerification: "required" }))
    await tick()
    // Required verification without Touch ID went to the browser; with it, Deadbolt asks.
    expect(await reply).toEqual({ fallback: true })
    h = passkeyHost(true)
    passkeys = new Passkeys(h.host, { openPopup: async () => {} })
    const again = call("get", pageSender(), 2, get({ rpId: "example.com", userVerification: "required" }))
    const prompt = await prompted()
    expect(prompt).toMatchObject({ kind: "get", rpId: "example.com", verify: true, passkeys: [{ ref: REF, username: "alex", vault: "Personal" }] })
    await passkeys.choose(1, prompt.id, { action: "use", ref: REF })
    expect(await again).toEqual({ credential: { credentialId: "Y3JlZA", clientDataJSON: GET_DATA, authenticatorData: "YWQ", signature: "c2ln", userHandle: "YWxleA" } })
    expect(h.requests[1]).toMatchObject({ type: "passkey-get", origin: "https://www.example.com", rpId: "example.com", ref: REF, challenge: CHALLENGE, userVerification: "required" })
  })

  test("no passkey the site allows: the browser's flow", async () => {
    expect(await call("get", pageSender(), 1, get({ allow: ["b3RoZXI"] }))).toEqual({ fallback: true })
  })

  test("an allow list with anything Shuvbolt can't read is the browser's, never allow-all", async () => {
    for (const allow of [[null], ["Y3JlZA", null], Array.from({ length: 65 }, () => "Y3JlZA")]) expect(await call("get", pageSender(), 1, get({ allow }))).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test("one prompt per tab at a time", async () => {
    const first = call("get", pageSender(), 1, get())
    await prompted()
    expect(await call("get", pageSender(), 2, get())).toEqual({ error: { name: "NotAllowedError", message: expect.any(String) } })
    passkeys.forgetTab(1)
    expect(await first).toMatchObject({ error: { name: "NotAllowedError" } })
  })
})

describe("aborts", () => {
  test("the page's AbortSignal ends the prompt", async () => {
    const reply = call("get", pageSender(), 9, get())
    await prompted()
    expect(passkeys.cancelFrom(pageSender({ documentId: "other-doc" }), 9)).toBe(false)
    expect(passkeys.cancelFrom(pageSender(), 9)).toBe(true)
    expect(await reply).toEqual({ error: { name: "AbortError", message: expect.any(String) } })
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test("an abort during Touch ID cancels the daemon's ceremony", async () => {
    h.hold()
    const reply = call("get", pageSender(), 9, get())
    await passkeys.choose(1, (await prompted()).id, { action: "use", ref: REF })
    await tick()
    passkeys.cancelFrom(pageSender(), 9)
    expect(await reply).toMatchObject({ error: { name: "AbortError" } })
    await tick()
    expect(h.requests.at(-1)).toEqual({ type: "passkey-cancel", request: 42 })
  })

  test("an abort while Shuvbolt is still getting ready ends the call there", async () => {
    const connected = gate()
    h.gates.connect = connected.wait
    const reply = call("get", pageSender(), 9, get())
    await tick()
    expect(passkeys.cancelFrom(pageSender(), 9)).toBe(true)
    expect(await reply).toEqual({ error: { name: "AbortError", message: expect.any(String) } })
    connected.open()
    await tick()
    await tick()
    expect(h.requests).toEqual([])
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test("navigation or a closed tab while listing: no prompt", async () => {
    const listed = gate()
    h.gates.list = listed.wait
    const navigated = call("get", pageSender(), 1, get())
    for (let i = 0; i < 5; i++) await tick()
    expect(kinds()).toEqual(["passkey-list"])
    passkeys.navigated({ tabId: 1, frameId: 0, documentId: "next-doc" })
    expect(await navigated).toMatchObject({ error: { name: "NotAllowedError" } })
    const closed = call("get", pageSender(), 2, get())
    passkeys.forgetTab(1)
    expect(await closed).toMatchObject({ error: { name: "NotAllowedError" } })
    listed.open()
    for (let i = 0; i < 5; i++) await tick()
    expect(passkeys.prompt(1)).toBeUndefined()
    expect(opened).toEqual([])
  })

  test("a document that changed unseen gets no prompt and nothing delivered", async () => {
    const listed = gate()
    h.gates.list = listed.wait
    const before = call("get", pageSender(), 1, get())
    for (let i = 0; i < 5; i++) await tick()
    // The frame has a new document, and no navigation event said so.
    fake.frames["1:0"] = { ...fake.frames["1:0"], documentId: "next-doc" }
    listed.open()
    expect(await before).toMatchObject({ error: { name: "NotAllowedError" } })
    expect(opened).toEqual([])

    fake.frames["1:0"] = { ...fake.frames["1:0"], documentId: "top-doc" }
    h.hold()
    const during = call("get", pageSender(), 2, get())
    await passkeys.choose(1, (await prompted()).id, { action: "use", ref: REF })
    for (let i = 0; i < 5; i++) await tick()
    fake.frames["1:0"] = { ...fake.frames["1:0"], documentId: "next-doc" }
    h.release()
    expect(await during).toMatchObject({ error: { name: "NotAllowedError" } })
  })

  test("a frame removed by its parent's navigation ends its calls", async () => {
    fake.frames["1:6"] = { url: "https://www.example.com/inner", documentId: "inner-doc", parentFrameId: 3 }
    const reply = call("get", pageSender({ frameId: 6, documentId: "inner-doc" }), 1, get())
    await prompted()
    delete fake.frames["1:6"]
    fake.frames["1:3"] = { ...fake.frames["1:3"], documentId: "new-frame-doc" }
    passkeys.navigated({ tabId: 1, frameId: 3, documentId: "new-frame-doc" })
    expect(await reply).toMatchObject({ error: { name: "NotAllowedError" } })
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test("navigating the frame ends its calls; another frame's stay", async () => {
    const top = call("get", pageSender(), 1, get())
    await prompted()
    passkeys.navigated({ tabId: 1, frameId: 3, documentId: "new-frame-doc" })
    expect(passkeys.prompt(1)).toBeDefined()
    passkeys.navigated({ tabId: 1, frameId: 0, documentId: "next-doc" })
    expect(await top).toMatchObject({ error: { name: "NotAllowedError" } })
    expect(passkeys.prompt(1)).toBeUndefined()
  })
})

/** A native port the test plays `deadbolt browser-host` on, for the real Host. */
class NativePort {
  sent: Array<Record<string, any>> = []
  private heard: Array<(m: unknown) => void> = []
  private gone: Array<() => void> = []
  onMessage = { addListener: (l: (m: unknown) => void) => this.heard.push(l) }
  onDisconnect = { addListener: (l: () => void) => this.gone.push(l) }
  constructor(private holdHello: boolean, private features = ["passkeys"]) {}
  postMessage(m: Record<string, any>) {
    this.sent.push(m)
    if (m.type === "hello" && !this.holdHello) this.hello()
    if (m.type === "passkey-list")
      queueMicrotask(() => this.push({ id: m.id, type: "passkeys", rpId: m.rpId ?? "www.example.com", canVerify: false, passkeys: [{ ref: REF, vault: "Personal", credentialId: "Y3JlZA", username: "alex" }] }))
    if (m.type === "passkey-get")
      queueMicrotask(() => this.push({ id: m.id, type: "passkey-assertion", credentialId: "Y3JlZA", clientDataJSON: clientData("webauthn.get", m.origin, false, m.challenge), authenticatorData: "YWQ", signature: "c2ln", userHandle: "YWxleA" }))
  }
  /** Answers the hello. */
  hello() {
    const id = this.sent.find((m) => m.type === "hello")!.id
    queueMicrotask(() => this.push({ id, type: "hello", protocol: PROTOCOL, version: "0.0.0", status: "ready", capabilities: this.features }))
  }
  push(m: unknown) {
    for (const l of this.heard) l(m)
  }
  exit() {
    for (const l of this.gone) l()
  }
}

test.each([
  [14_620, 19_494], // The size of Google's challenge.
  [64 * 1024, 87_382],
])("sign-in preserves a %i-byte challenge through the native host", async (bytes, encodedLength) => {
  const port = new NativePort(false)
  const host = new Host(() => port as unknown as chrome.runtime.Port)
  passkeys = new Passkeys(host, { openPopup: async () => {} })
  const options = serializeGet({ publicKey: { challenge: new Uint8Array(bytes).fill(0xff) } })
  expect(options.challenge).toHaveLength(encodedLength)
  expect(parseOptions("get", options)).toMatchObject({ challenge: options.challenge })

  const reply = call("get", pageSender(), 1, options)
  await passkeys.choose(1, (await prompted()).id, { action: "use", ref: REF })
  expect(await reply).toMatchObject({
    credential: { credentialId: "Y3JlZA", clientDataJSON: clientData("webauthn.get", "https://www.example.com", false, options.challenge) },
  })
  expect(port.sent.at(-1)).toMatchObject({ type: "passkey-get", challenge: options.challenge })
})

describe("a ceremony waiting on a reconnect", () => {
  for (const [kind, end] of [
    ["create", "abort"],
    ["get", "navigation"],
    ["create", "navigation"],
    ["get", "abort"],
  ] as const)
    test(`${kind}: ${end} while the host reconnects, and the daemon never hears of it`, async () => {
      const ports: NativePort[] = []
      const host = new Host(() => {
        const port = new NativePort(ports.length > 0)
        ports.push(port)
        return port as unknown as chrome.runtime.Port
      }, () => "ab".repeat(32))
      passkeys = new Passkeys(host, { openPopup: async () => {} })
      const reply = call(kind, pageSender(), 1, kind === "create" ? create() : get())
      const prompt = await prompted()
      // The host goes away while the user is asked; the user approves.
      ports[0].exit()
      await passkeys.choose(1, prompt.id, kind === "create" ? { action: "save" } : { action: "use", ref: REF })
      for (let i = 0; i < 20 && ports.length < 2; i++) await tick()
      expect(ports).toHaveLength(2)
      if (end === "abort") passkeys.cancelFrom(pageSender(), 1)
      else passkeys.navigated({ tabId: 1, frameId: 0, documentId: "next-doc" })
      expect(await reply).toMatchObject({ error: { name: end === "abort" ? "AbortError" : "NotAllowedError" } })
      ports[1].hello()
      for (let i = 0; i < 10; i++) await tick()
      expect(host.status.state).toBe("ready")
      expect(ports[1].sent.map((m) => m.type)).toEqual(["hello"])
    })
})

describe("limits", () => {
  test("a flooding page holds at most a tab's slots, and lists once", async () => {
    const listed = gate()
    h.gates.list = listed.wait
    const replies = Array.from({ length: 20 }, (_, i) => call(i % 2 ? "create" : "get", pageSender(), i + 1, i % 2 ? create() : get()))
    // Past the tab's slots, refused at once, before the host hears anything.
    const late = await Promise.all(replies.slice(8))
    expect(late.every((r) => "error" in r && r.error.name === "NotAllowedError")).toBe(true)
    listed.open()
    await prompted()
    expect(kinds()).toEqual(["passkey-list"])
    passkeys.forgetTab(1)
    await Promise.all(replies)
  })

  test("each document lists a few at once, then one a second", async () => {
    let now = 1_000_000
    passkeys = new Passkeys(h.host, { openPopup: async () => {}, now: () => now })
    // Nothing the site allows: each call lists, then goes to the browser.
    for (let i = 1; i <= 4; i++) expect(await call("get", pageSender(), i, get({ allow: ["b3RoZXI"] }))).toEqual({ fallback: true })
    expect(await call("get", pageSender(), 5, get({ allow: ["b3RoZXI"] }))).toMatchObject({ error: { name: "NotAllowedError" } })
    // Another document has its own.
    fake.frames["1:3"] = { url: "https://www.example.com/frame", documentId: "frame-doc", parentFrameId: 0 }
    expect(await call("get", pageSender({ frameId: 3, documentId: "frame-doc" }), 6, get({ allow: ["b3RoZXI"] }))).toEqual({ fallback: true })
    now += 1000
    expect(await call("get", pageSender(), 7, get({ allow: ["b3RoZXI"] }))).toEqual({ fallback: true })
    expect(kinds()).toEqual(Array(6).fill("passkey-list"))
  })

  test("the host's rate limit is the page's NotAllowedError", async () => {
    const send = h.host.send.bind(h.host)
    ;(h.host as { send: unknown }).send = async (req: Request, ...rest: unknown[]) => {
      if (req.type === "passkey-list") throw new HostError("rate_limited", "slow down")
      return (send as (...a: unknown[]) => unknown)(req, ...rest)
    }
    expect(await call("get", pageSender(), 1, get())).toMatchObject({ error: { name: "NotAllowedError" } })
  })
})

describe("autofill sign-in (conditional mediation)", () => {
  const target = { tabId: 1, frameId: 0, documentId: "top-doc", origin: "https://www.example.com" }

  test("offers the passkeys in that document's inline menu and signs with the pick", async () => {
    let answered: HookReply | null = null
    void call("get", pageSender(), 5, get({ mediation: "conditional" })).then((r) => (answered = r))
    for (let i = 0; i < 20 && !passkeys.menuPasskeys(target, "username").length; i++) await tick()
    expect(passkeys.menuPasskeys(target, "username")).toEqual([{ ref: REF, vault: "Personal", username: "alex" }])
    expect(passkeys.menuPasskeys(target, "otp")).toEqual([])
    expect(passkeys.menuPasskeys({ ...target, documentId: "other-doc" }, "username")).toEqual([])
    expect(passkeys.prompt(1)).toBeUndefined()
    expect(await passkeys.menuPick({ ...target, documentId: "other-doc" }, REF)).toBeNull()
    expect(await passkeys.menuPick(target, OTHER)).toBeNull()
    expect(await passkeys.menuPick(target, REF)).toEqual({ ok: true })
    await tick()
    expect(answered).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
    expect(await passkeys.menuPick(target, REF)).toBeNull()
  })

  const conditional = get({ mediation: "conditional" })
  test.each([false, true])("only allowed keys are looked up; a lookup failure leaves the original pick usable (failure: %s)", async (failure) => {
    const lookups: unknown[] = []
    Object.assign(h.host, {
      async menuLinks(...args: unknown[]) {
        lookups.push(args)
        if (failure) throw new Error("worker unavailable")
        return new Map([[REF, OTHER]])
      },
    })
    expect(await call("get", pageSender(), 1, get({ mediation: "conditional", allow: ["bm8"] }))).toEqual({ fallback: true })
    expect(await call("get", pageSender(), 2, get({ mediation: "conditional", userVerification: "required" }))).toEqual({ fallback: true })
    expect(lookups).toEqual([])
    // The two excluded calls consumed the document's four listing tokens.
    const sender = pageSender({ frameId: 3, documentId: "frame-doc" })
    const frame = { ...target, frameId: 3, documentId: "frame-doc" }
    const pending = call("get", sender, 3, get({ mediation: "conditional", rpId: "example.com", allow: ["Y3JlZA"] }))
    await settle()
    expect(lookups).toEqual([[target.origin, "example.com", [REF]]])
    const keys = passkeys.menuPasskeys(frame, "email")
    expect(keys.map((k) => [k.ref, k.parent])).toEqual([[REF, failure ? undefined : OTHER]])
    expect(await passkeys.menuPick(frame, OTHER)).toBeNull()
    expect(kinds()).not.toContain("passkey-get")
    expect(await passkeys.menuPick(frame, REF)).toEqual({ ok: true })
    expect(await pending).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
  })

  test.each(["listing", "links"])("a newer challenge owns the menu even when the older %s finishes last, without an abort", async (stage) => {
    const held = gate()
    if (stage === "listing") h.gates.list = held.wait
    else Object.assign(h.host, { menuLinks: async () => { await held.wait; return new Map([[REF, OTHER]]) } })
    const first = call("get", pageSender(), 1, { ...conditional, rpId: "example.com", challenge: b64("the older challenge") })
    await settle()
    expect(passkeys.menuPasskeys(target, "username")).toEqual(stage === "listing" ? [] : [{ ref: REF, username: "alex", vault: "Personal" }])
    h.gates.list = undefined
    Object.assign(h.host, { menuLinks: undefined })
    const second = call("get", pageSender(), 2, conditional)
    await settle()
    held.open()
    await settle()
    expect(await first).toMatchObject({ error: { name: "NotAllowedError" } })
    expect(passkeys.menuPasskeys(target, "username")[0].parent).toBeUndefined()
    expect(await passkeys.menuPick(target, REF)).toEqual({ ok: true })
    expect(h.requests.at(-1)).toMatchObject({ type: "passkey-get", challenge: CHALLENGE })
    expect(await second).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
  })

  test("an open login menu gets standalone keys immediately and refreshes again when links arrive", async () => {
    const held = gate()
    Object.assign(h.host, { menuLinks: async () => { await held.wait; return new Map([[REF, ACCOUNTS[0].ref]]) } })
    const autofill = new Autofill(fakeHost().host, passkeys)
    const { token } = await autofill.query(pageSender(), ["email", "password"], "email", 1, true)
    const load = () => autofill.menuLoad(token!, menuSender(), target.origin)
    expect(await load()).toMatchObject({ kind: "accounts" })
    const refresh = { type: "db:menu-refresh", token }
    const pending = call("get", pageSender(), 1, conditional)
    await settle()
    expect(fake.sent).toContainEqual(refresh)
    expect(await load()).toMatchObject({ passkeys: [{ ref: REF, vault: "Personal", username: "alex" }] })
    expect(passkeys.menuPasskeys(target, "email")[0].parent).toBeUndefined()
    fake.sent.length = 0
    held.open()
    await settle()
    expect(fake.sent).toContainEqual(refresh)
    expect(await load()).toMatchObject({ passkeys: [{ ref: REF, parent: ACCOUNTS[0].ref }] })
    passkeys.cancelFrom(pageSender(), 1)
    expect(await pending).toMatchObject({ error: { name: "AbortError" } })
  })

  test("cancelling during the worker lookup cannot replace a later conditional request", async () => {
    const held = gate()
    Object.assign(h.host, { menuLinks: async () => { await held.wait; return new Map([[REF, OTHER]]) } })
    const pending = call("get", pageSender(), 1, conditional)
    await settle()
    expect(passkeys.cancelFrom(pageSender(), 1)).toBe(true)
    expect(await pending).toMatchObject({ error: { name: "AbortError" } })
    Object.assign(h.host, { menuLinks: undefined })
    const later = call("get", pageSender(), 2, conditional)
    await settle()
    held.open()
    await settle()
    expect(await passkeys.menuPick(target, REF)).toEqual({ ok: true })
    expect(await later).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
  })

  /** Apple's sign-in frame in App Store Connect: another origin of the top page's site. */
  const LOGIN_FRAME = { frameId: 8, url: "https://idmsa.example.com/signin", origin: "https://idmsa.example.com", documentId: "idmsa-doc" }
  const loginFrame = { tabId: 1, frameId: 8, documentId: "idmsa-doc", origin: "https://idmsa.example.com" }
  beforeEach(() => {
    fake.frames["1:8"] = { url: LOGIN_FRAME.url, documentId: LOGIN_FRAME.documentId, parentFrameId: 0 }
  })

  /** The call's answer so far: null while it's held. */
  function watch(sender: chrome.runtime.MessageSender, request = 5) {
    const seen: { reply: HookReply | null } = { reply: null }
    void call("get", sender, request, conditional).then((r) => (seen.reply = r))
    return seen
  }
  const settle = async () => {
    for (let i = 0; i < 20; i++) await tick()
  }

  // Where Deadbolt's menu opens, it holds the call (the browser's dropdown
  // would cover the menu) whenever it has logins or passkeys for the site.
  const cases: Array<[string, chrome.runtime.MessageSender, { logins: number; passkeys: boolean; locked?: boolean }, "held" | "fallback"]> = [
    ["top page, passkeys", pageSender(), { logins: 0, passkeys: true }, "held"],
    ["top page, logins only", pageSender(), { logins: 2, passkeys: false }, "held"],
    ["top page, neither", pageSender(), { logins: 0, passkeys: false }, "fallback"],
    ["top page, locked", pageSender(), { logins: 2, passkeys: true, locked: true }, "fallback"],
    ["same-origin frame, passkeys", pageSender({ frameId: 3, documentId: "frame-doc" }), { logins: 0, passkeys: true }, "held"],
    ["same-origin frame, neither", pageSender({ frameId: 3, documentId: "frame-doc" }), { logins: 0, passkeys: false }, "fallback"],
    ["same-site frame, logins", pageSender(LOGIN_FRAME), { logins: 1, passkeys: true }, "held"],
    ["same-site frame, passkeys only", pageSender(LOGIN_FRAME), { logins: 0, passkeys: true }, "fallback"],
    ["same-site frame, neither", pageSender(LOGIN_FRAME), { logins: 0, passkeys: false }, "fallback"],
    ["same-site frame, locked", pageSender(LOGIN_FRAME), { logins: 1, passkeys: true, locked: true }, "fallback"],
    ["cross-site frame, logins", pageSender({ frameId: 4, url: "https://ads.example.net/frame", origin: "https://ads.example.net", documentId: "ads-doc" }), { logins: 1, passkeys: true }, "fallback"],
  ]
  for (const [name, sender, has, expected] of cases)
    test(`${name}: ${expected}`, async () => {
      h.answers.logins = has.logins
      h.answers.passkeys = has.passkeys
      if (has.locked) (h.host as { status: { state: string } }).status = { state: "locked", version: "0.0.0" } as never
      const seen = watch(sender)
      await settle()
      // Locked, the browser's call is one the unlock takes back (see Passkeys.later).
      expect(seen.reply).toEqual(expected === "held" ? null : has.locked ? { fallback: true, later: true } : { fallback: true })
      expect(passkeys.prompt(1)).toBeUndefined()
      // Only a frame on one origin all the way up lists passkeys: elsewhere the daemon's client data wouldn't be true.
      if (sender.origin !== "https://www.example.com") expect(kinds()).not.toContain("passkey-list")
    })

  test("a held call in a same-site login frame offers its logins only, and a picked login leaves it waiting", async () => {
    h.answers.logins = 1
    const seen = watch(pageSender(LOGIN_FRAME))
    await settle()
    expect(passkeys.menuPasskeys(loginFrame, "username")).toEqual([])
    expect(await passkeys.menuPick(loginFrame, REF)).toBeNull()
    expect(seen.reply).toBeNull()
    // Another frame's navigation leaves it; the page's AbortSignal ends it.
    passkeys.navigated({ tabId: 1, frameId: 3, documentId: "new-frame-doc" })
    await settle()
    expect(seen.reply).toBeNull()
    expect(passkeys.cancelFrom(pageSender(LOGIN_FRAME), 5)).toBe(true)
    await settle()
    expect(seen.reply).toEqual({ error: { name: "AbortError", message: expect.any(String) } })
  })

  test("a held login frame's call ends when its frame or the top page navigates", async () => {
    h.answers.logins = 1
    const frameGone = watch(pageSender(LOGIN_FRAME), 5)
    await settle()
    fake.frames["1:8"] = { ...fake.frames["1:8"], documentId: "idmsa-next" }
    passkeys.navigated({ tabId: 1, frameId: 8, documentId: "idmsa-next" })
    await settle()
    expect(frameGone.reply).toMatchObject({ error: { name: "NotAllowedError" } })
    fake.frames["1:8"] = { ...fake.frames["1:8"], documentId: LOGIN_FRAME.documentId }
    const topGone = watch(pageSender(LOGIN_FRAME), 6)
    await settle()
    passkeys.navigated({ tabId: 1, frameId: 0, documentId: "next-doc" })
    await settle()
    expect(topGone.reply).toMatchObject({ error: { name: "NotAllowedError" } })
  })

  test("a same-origin frame's held call offers its passkeys and signs with the pick", async () => {
    const frame = { tabId: 1, frameId: 3, documentId: "frame-doc", origin: "https://www.example.com" }
    const seen = watch(pageSender({ frameId: 3, documentId: "frame-doc" }))
    await settle()
    expect(passkeys.menuPasskeys(frame, "password")).toEqual([{ ref: REF, vault: "Personal", username: "alex" }])
    expect(passkeys.menuPasskeys(target, "username")).toEqual([])
    expect(await passkeys.menuPick(frame, REF)).toEqual({ ok: true })
    await settle()
    expect(seen.reply).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
  })

  test("a top page with logins but no passkeys is held without passkey rows, until aborted", async () => {
    h.answers.logins = 1
    h.answers.passkeys = false
    const seen = watch(pageSender())
    await settle()
    expect(passkeys.menuPasskeys(target, "username")).toEqual([])
    expect(seen.reply).toBeNull()
    expect(passkeys.cancelFrom(pageSender(), 5)).toBe(true)
    await settle()
    expect(seen.reply).toEqual({ error: { name: "AbortError", message: expect.any(String) } })
  })

  test("a call asking for client extension outputs is held for the logins alone, without Deadbolt's passkeys", async () => {
    const prf = get({ mediation: "conditional", hasUnsupportedExtensions: true })
    // No logins: the browser's, as before, and no passkey was listed for it.
    const seen: { none: HookReply | null; logins: HookReply | null } = { none: null, logins: null }
    void call("get", pageSender(), 5, prf).then((r) => (seen.none = r))
    await settle()
    expect(seen.none).toEqual({ fallback: true })
    // Logins: held, so the browser's dropdown can't cover the menu, with no passkey rows.
    h.answers.logins = 1
    void call("get", pageSender(), 6, prf).then((r) => (seen.logins = r))
    await settle()
    expect(seen.logins).toBeNull()
    expect(passkeys.menuPasskeys(target, "username")).toEqual([])
    expect(kinds()).not.toContain("passkey-list")
    // A modal call is still the browser's sheet at once.
    expect(await call("get", pageSender(), 7, get({ hasUnsupportedExtensions: true }))).toEqual({ fallback: true })
  })

  test("a trusted sign-in embed on another site is held for its logins; any other cross-site frame is the browser's", async () => {
    const AUTH = { frameId: 9, url: "https://idmsa.apple.com/appleauth/auth/signin", origin: "https://idmsa.apple.com", documentId: "auth-doc" }
    fake.frames["1:0"] = { url: "https://www.icloud.com/", documentId: "top-doc", parentFrameId: -1 }
    fake.frames["1:9"] = { url: AUTH.url, documentId: AUTH.documentId, parentFrameId: 0 }
    h.answers.logins = 1
    const held = watch(pageSender(AUTH), 5)
    await settle()
    expect(held.reply).toBeNull()
    expect(kinds()).toEqual(["list"])
    expect(passkeys.menuPasskeys({ tabId: 1, frameId: 9, documentId: "auth-doc", origin: AUTH.origin }, "username")).toEqual([])
    // The same frame under any other site's page.
    fake.frames["1:0"] = { url: "https://www.example.net/", documentId: "top-doc", parentFrameId: -1 }
    const other = watch(pageSender(AUTH), 6)
    await settle()
    expect(other.reply).toEqual({ fallback: true })
    // The held call ends once its top page is no longer the trusted one.
    expect(held.reply).toBeNull()
    passkeys.navigated({ tabId: 1, frameId: 0, documentId: "elsewhere-doc" })
    await settle()
    expect(held.reply).toMatchObject({ error: { name: "NotAllowedError" } })
  })

  test("locked: the browser gets the call, marked to be asked again, and the unlock tells that document's hook", async () => {
    const lock = (state: string) => void ((h.host as { status: { state: string } }).status = { state, version: "0.0.0" } as never)
    h.answers.logins = 1
    lock("locked")
    expect(await call("get", pageSender(), 5, conditional)).toEqual({ fallback: true, later: true })
    expect(await call("get", pageSender(LOGIN_FRAME), 6, conditional)).toEqual({ fallback: true, later: true })
    // A modal call is never taken back: the browser's sheet is the user's own choice.
    expect(await call("get", pageSender(), 7, get())).toEqual({ fallback: true })
    expect(kinds()).toEqual([])
    // Left locked, nothing more happens. A worker restart forgets nothing.
    passkeys = new Passkeys(h.host, { openPopup: async () => {} })
    expect(fake.delivered).toEqual([])
    lock("ready")
    await passkeys.unlocked()
    expect(fake.delivered.map((d) => [d.message.type, (d.options as { documentId: string }).documentId])).toEqual([["db:passkey-retry", "top-doc"], ["db:passkey-retry", "idmsa-doc"]])
    // Told once: the next unlock has nothing to take back.
    await passkeys.unlocked()
    expect(fake.delivered).toHaveLength(2)
    // The hook asks again, and now Deadbolt holds the call.
    const again = watch(pageSender(), 8)
    await settle()
    expect(again.reply).toBeNull()
  })
  test("modal sign-in is unchanged: with logins but no passkeys, the browser's sheet", async () => {
    h.answers.logins = 1
    h.answers.passkeys = false
    expect(await call("get", pageSender(), 1, get())).toEqual({ fallback: true })
    expect(await call("get", pageSender(LOGIN_FRAME), 2, get())).toEqual({ fallback: true })
  })
})

describe("user verification", () => {
  test("the prompt says Touch ID comes next only when the daemon will ask", async () => {
    h = passkeyHost(true)
    passkeys = new Passkeys(h.host, { openPopup: async () => {} })
    const discouraged = call("create", pageSender(), 1, create({ userVerification: "discouraged" }))
    const p1 = await prompted()
    expect(p1.verify).toBe(false)
    await passkeys.choose(1, p1.id, { action: "save" })
    await discouraged
    const preferred = call("create", pageSender(), 2, create())
    const p2 = await prompted()
    expect(p2.verify).toBe(true)
    await passkeys.choose(1, p2.id, { action: "save" })
    await preferred
    expect(h.requests.filter((r) => r.type === "passkey-create").map((r) => (r as { userVerification: string }).userVerification)).toEqual(["discouraged", "preferred"])
  })

  /** A provider chain owning the page's call, as bg/provider-chain.ts hooks in: `[]` ends it. */
  function chained(canVerify: boolean) {
    h = passkeyHost(canVerify)
    passkeys = new Passkeys(h.host, { openPopup: async () => {} })
    const session = new AbortController()
    const ended: boolean[] = []
    passkeys.automaticSession = () => (session.signal.aborted ? undefined : session.signal)
    passkeys.automatic = async (_target, keys) => {
      if (session.signal.aborted) return undefined
      if (!keys.length) { ended.push(true); session.abort(); return null }
      return { ref: keys[0].ref, signal: session.signal }
    }
    return ended
  }

  test("a provider chain signs without a prompt only where the daemon verifies the person", async () => {
    const ended = chained(true)
    h.answers.verified = true
    expect(await call("get", pageSender(), 1, get({ userVerification: "preferred" }))).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
    expect(h.requests.at(-1)).toMatchObject({ type: "passkey-get", freshVerification: true })
    expect(ended).toEqual([])
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test("a registration while the chain runs is the browser's, and doesn't end the chain", async () => {
    const ended = chained(true)
    // The provider page asks for a passkey right after signing in ("create a passkey?"): not the chain's call.
    expect(await call("create", pageSender(), 1, create())).toEqual({ fallback: true })
    expect(ended).toEqual([])
    expect(kinds()).toEqual([])
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test.each([[false, "preferred"], [true, "discouraged"], [false, "discouraged"]] as const)("canVerify %p and %s: the chain ends and the usual prompt asks", async (canVerify, userVerification) => {
    const ended = chained(canVerify)
    const reply = call("get", pageSender(), 1, get({ userVerification }))
    const prompt = await prompted()
    expect(ended).toEqual([true])
    expect(kinds()).not.toContain("passkey-get")
    await passkeys.choose(1, prompt.id, { action: "use", ref: REF })
    expect(await reply).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
  })
})

describe("passphrase user verification (no Touch ID)", () => {
  beforeEach(() => {
    h = passkeyHost(false, true)
    passkeys = new Passkeys(h.host, { openPopup: async (tabId) => void opened.push(tabId) })
  })

  test("required verification asks for the passphrase instead of the browser", async () => {
    fake.answer = () => false
    const reply = call("create", pageSender(), 1, create({ userVerification: "required" }))
    const prompt = await prompted()
    expect(prompt).toMatchObject({ kind: "create", rpId: "www.example.com", verify: false, passphrase: true })
    await tick() // The in-page surface failed to load; the toolbar is the fallback.
    expect(opened).toEqual([1])
    // Nothing went to the daemon yet: the passphrase comes first.
    expect(kinds()).toEqual(["passkey-list"])
    expect(await passkeys.choose(1, prompt.id, { action: "save", passphrase: PASSPHRASE })).toEqual({ ok: true })
    expect(await reply).toMatchObject({ credential: { credentialId: "bmV3" } })
    expect(h.requests.at(-1)).toMatchObject({ type: "passkey-create", userVerification: "required", passphrase: PASSPHRASE })
  })

  test("a wrong passphrase keeps the prompt up; the right one finishes the sign-in", async () => {
    const reply = call("get", pageSender(), 1, get({ userVerification: "required" }))
    const prompt = await prompted()
    expect(prompt).toMatchObject({ kind: "get", verify: false, passphrase: true, passkeys: [{ ref: REF, username: "alex" }] })
    expect(await passkeys.choose(1, prompt.id, { action: "use", ref: REF, passphrase: "nope" })).toEqual({
      ok: false,
      retry: true,
      message: "That passphrase is wrong. Try again.",
    })
    // The same prompt: the page's WebAuthn call never failed.
    expect(passkeys.prompt(1)?.id).toBe(prompt.id)
    expect(fake.badges[1]).toBe("1")
    expect(await passkeys.choose(1, prompt.id, { action: "use", ref: REF, passphrase: PASSPHRASE })).toEqual({ ok: true })
    expect(await reply).toMatchObject({ credential: { credentialId: "Y3JlZA", clientDataJSON: GET_DATA } })
    expect(kinds()).toEqual(["passkey-list", "passkey-get", "passkey-get"])
  })

  test("the guess backoff keeps the prompt, in the daemon's own words", async () => {
    const reply = call("get", pageSender(), 1, get({ userVerification: "required" }))
    const prompt = await prompted()
    const send = h.host.send.bind(h.host)
    ;(h.host as { send: unknown }).send = async (req: Request, ...rest: unknown[]) => {
      if (req.type === "passkey-get") throw new HostError("rate_limited", "Too many wrong passphrases. Try again in 30 s.")
      return (send as (...a: unknown[]) => unknown)(req, ...rest)
    }
    expect(await passkeys.choose(1, prompt.id, { action: "use", ref: REF, passphrase: PASSPHRASE })).toEqual({
      ok: false,
      retry: true,
      message: "Too many wrong passphrases. Try again in 30 s.",
    })
    expect(passkeys.prompt(1)?.id).toBe(prompt.id)
    // Aborting the page's call still ends it.
    expect(passkeys.cancelFrom(pageSender(), 1)).toBe(true)
    expect(await reply).toEqual({ error: { name: "AbortError", message: expect.any(String) } })
  })

  test("an empty passphrase never reaches the daemon", async () => {
    call("create", pageSender(), 1, create({ userVerification: "required" }))
    const prompt = await prompted()
    expect(await passkeys.choose(1, prompt.id, { action: "save" })).toEqual({ ok: false, retry: true, message: "Enter your passphrase." })
    expect(passkeys.prompt(1)?.id).toBe(prompt.id)
    expect(kinds()).toEqual(["passkey-list"])
  })

  test("required with neither Touch ID nor a passphrase still falls back, as before", async () => {
    h = passkeyHost(false, false)
    passkeys = new Passkeys(h.host, { openPopup: async () => {} })
    expect(await call("get", pageSender(), 1, get({ userVerification: "required" }))).toEqual({ fallback: true })
    expect(kinds()).toEqual(["passkey-list"])
    expect(passkeys.prompt(1)).toBeUndefined()
  })

  test("the inline menu offers them, and a pick asks for the passphrase", async () => {
    const target = { tabId: 1, frameId: 0, documentId: "top-doc", origin: "https://www.example.com" }
    const seen: { reply: HookReply | null } = { reply: null }
    void call("get", pageSender(), 5, get({ mediation: "conditional", userVerification: "required" })).then((r) => (seen.reply = r))
    for (let i = 0; i < 20 && !passkeys.menuPasskeys(target, "username").length; i++) await tick()
    expect(passkeys.menuPasskeys(target, "username")).toEqual([{ ref: REF, vault: "Personal", username: "alex" }])
    expect(await passkeys.menuPick(target, REF)).toEqual({ ok: true, continues: true })
    const prompt = await prompted()
    expect(prompt).toMatchObject({ kind: "get", passphrase: true, passkeys: [{ ref: REF, username: "alex" }] })
    expect(await passkeys.choose(1, prompt.id, { action: "use", ref: REF, passphrase: PASSPHRASE })).toEqual({ ok: true })
    for (let i = 0; i < 20 && !seen.reply; i++) await tick()
    expect(seen.reply).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
  })
})

describe("what a reload waits for", () => {
  test("a prompt or a ceremony is busy; an autofill call waiting in a page never is", async () => {
    expect(passkeys.busy()).toBe(false)
    // An autofill sign-in waits in the page for a pick: a page left open would put every reload off.
    const target = { tabId: 1, frameId: 0, documentId: "top-doc", origin: "https://www.example.com" }
    const conditional = call("get", pageSender(), 1, get({ mediation: "conditional" }))
    for (let i = 0; i < 20 && !passkeys.menuPasskeys(target, "username").length; i++) await tick()
    expect(passkeys.busy()).toBe(false)
    // A prompt waits on the user.
    void call("create", pageSender(), 2, create())
    await prompted()
    expect(passkeys.busy()).toBe(true)
    await passkeys.choose(1, passkeys.prompt(1)!.id, { action: "cancel" })
    expect(passkeys.busy()).toBe(false)
    expect(passkeys.cancelFrom(pageSender(), 1)).toBe(true)
    expect(await conditional).toEqual({ error: { name: "AbortError", message: expect.any(String) } })
  })
})

describe("recent passkey verification", () => {
  test.each([
    ["create", false],
    ["get", false],
    ["get", true],
  ] as const)("%s with Touch ID available=%s still asks for a click without extra verification", async (kind, touchId) => {
    h = passkeyHost(touchId, !touchId)
    h.answers.verified = true
    passkeys = new Passkeys(h.host, { openPopup: async () => {} })
    const reply = call(kind, pageSender(), 1, (kind === "create" ? create : get)({ userVerification: "required" }))
    const prompt = await prompted()
    const card = passkeyCard(prompt, 1, { chosen: () => {}, ended: () => {} })
    expect(card.querySelector("input[type=password]")).toBeNull()
    expect(card.textContent).not.toContain("Touch ID")
    expect(kinds()).toEqual(["passkey-list"])
    expect(await passkeys.choose(1, prompt.id, kind === "create" ? { action: "save" } : { action: "use", ref: REF })).toEqual({ ok: true })
    expect(await reply).toMatchObject({ credential: { credentialId: kind === "create" ? "bmV3" : "Y3JlZA" } })
    expect(h.requests.at(-1)).not.toHaveProperty("passphrase")
  })

  test.each([true, false])("an inline pick checks whether the window is still active: %s", async (active) => {
    h = passkeyHost(false, true)
    h.answers.verified = true
    passkeys = new Passkeys(h.host, { openPopup: async () => {} })
    const target = { tabId: 1, frameId: 0, documentId: "top-doc", origin: "https://www.example.com" }
    const reply = call("get", pageSender(), 1, get({ userVerification: "required", mediation: "conditional" }))
    for (let i = 0; i < 20 && !passkeys.menuPasskeys(target, "username").length; i++) await tick()
    h.answers.verified = active
    expect(await passkeys.menuPick(target, REF)).toEqual(active ? { ok: true } : { ok: true, continues: true })
    if (active) {
      expect(passkeys.prompt(1)).toBeUndefined()
      expect(h.requests.at(-1)).not.toHaveProperty("passphrase")
    } else {
      const prompt = await prompted()
      expect(prompt.passphrase).toBe(true)
      await passkeys.choose(1, prompt.id, { action: "use", ref: REF, passphrase: PASSPHRASE })
    }
    expect(await reply).toMatchObject({ credential: { credentialId: "Y3JlZA" } })
  })
})

describe("the popup's passphrase prompt", () => {
  const prompt: PasskeyPrompt = { id: "p1", rpId: "example.com", kind: "create", username: "alex", registered: false, verify: false, passphrase: true }

  test("only one choice can be authorized and sent at a time, including a retry", async () => {
    const checking = gate()
    let checks = 0
    const sent: PasskeyChoice[] = []
    const card = passkeyCard(prompt, undefined, {
      authorize: async () => { checks++; await checking.wait; return true },
      answer: async (choice) => { sent.push(choice); return { ok: false, retry: true } },
      chosen() {}, ended() {},
    })
    document.body.append(card)
    const input = card.querySelector<HTMLInputElement>("input.passphrase")!
    const button = card.querySelector<HTMLButtonElement>("button.primary")!
    input.value = "first"
    button.click()
    button.click()
    expect(checks).toBe(1)
    expect(sent).toEqual([])
    checking.open()
    await settle()
    expect(sent).toEqual([{ action: "save", passphrase: "first" }])
    input.value = "second"
    button.click()
    await settle()
    expect(checks).toBe(2)
    expect(sent).toHaveLength(2)
    card.remove()
  })
  test("a wrong passphrase keeps it up with the error, and Enter on a right one chooses", async () => {
    const chosen: PasskeyChoice[] = []
    let ended = 0
    const answers: unknown[] = [{ ok: false, retry: true, message: "That passphrase is wrong. Try again." }, { ok: true }]
    fake.runtimeAnswer = () => answers.shift()
    const card = passkeyCard(prompt, 1, { chosen: (choice) => chosen.push(choice), ended: () => void ended++ })
    document.body.append(card)
    const input = card.querySelector<HTMLInputElement>("input.passphrase")!
    expect([input.type, input.autocomplete]).toEqual(["password", "off"])
    await new Promise((resolve) => requestAnimationFrame(resolve))
    expect(document.activeElement).toBe(input)

    input.value = "nope"
    card.querySelector<HTMLButtonElement>("button.primary")!.click()
    await settle()
    // Still up: the page's WebAuthn call is still waiting, not failed.
    expect(chosen).toEqual([])
    expect(ended).toBe(0)
    expect(card.isConnected).toBe(true)
    expect(input.value).toBe("")
    expect(document.activeElement).toBe(input)
    expect(card.querySelector(".error")?.textContent).toBe("That passphrase is wrong. Try again.")
    expect(card.querySelector<HTMLButtonElement>("button.primary")!.disabled).toBe(false)
    expect(fake.sent.at(-1)).toMatchObject({ type: "pk:popup-choose", tabId: 1, id: "p1", choice: { action: "save", passphrase: "nope" } })

    input.value = "correct horse"
    input.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter" }))
    await settle()
    expect(chosen).toEqual([{ action: "save", passphrase: "correct horse" }])
    expect(ended).toBe(0)
    card.remove()
  })

  test("keyboard focus lands on the passphrase, then the default action, never another device first", () => {
    const focus = (p: PasskeyPrompt) => {
      const card = passkeyCard(p, undefined, { authorize: async () => true, answer: async () => null, chosen() {}, ended() {} })
      const el = passkeyFocus(card)
      return el instanceof HTMLInputElement ? "passphrase" : el?.textContent
    }
    expect(focus(prompt)).toBe("passphrase")
    expect(focus({ ...prompt, passphrase: false })).toBe("Save")
    expect(focus({ ...prompt, passphrase: false, registered: true } as PasskeyPrompt)).toBe("OK")
    expect(focus({ ...prompt, passphrase: false, kind: "get", passkeys: [{ ref: REF, vault: "Personal" }] } as PasskeyPrompt)).toBe("Sign in")
  })

  test("a request that truly ended says so instead of pretending", async () => {
    fake.runtimeAnswer = () => ({ ok: false })
    const card = passkeyCard({ ...prompt, kind: "get", passkeys: [{ ref: REF, vault: "Personal" }] } as PasskeyPrompt, 1, { chosen: () => {}, ended: () => {} })
    document.body.append(card)
    card.querySelector<HTMLInputElement>("input.passphrase")!.value = "correct horse"
    card.querySelector<HTMLButtonElement>("button.primary")!.click()
    await settle()
    expect(card.querySelector(".error")?.textContent).toBe("This request has ended.")
    card.remove()
  })
})

describe("host replies", () => {
  test("passkey replies keep only documented, well-formed fields", () => {
    expect(parseHostMessage({ id: 1, type: "passkeys", rpId: "example.com", canVerify: true, passkeys: [{ ref: REF, vault: "P", credentialId: "Y3JlZA", privateKey: "x" }, { ref: "bad" }] })).toEqual({
      kind: "reply",
      id: 1,
      reply: { type: "passkeys", rpId: "example.com", canVerify: true, canVerifyPassphrase: false, passkeys: [{ ref: REF, vault: "P", credentialId: "Y3JlZA", username: undefined, created: undefined }] },
    })
    expect(parseHostMessage({ id: 2, type: "passkeys", rpId: "example.com", canVerify: false, canVerifyPassphrase: true, passkeys: [] })).toMatchObject({
      reply: { canVerify: false, canVerifyPassphrase: true },
    })
    expect(parseHostMessage({ id: 3, type: "passkeys", rpId: "example.com", verified: true, passkeys: [{ ref: REF, credentialId: "Y3JlZA", verified: true }] })).toMatchObject({
      reply: { verified: true, passkeys: [{ ref: REF, verified: true }] },
    })
    // The retired browser-only vault's asksPassphrase isn't in the protocol: it's dropped.
    expect(parseHostMessage({ id: 1, type: "passkeys", rpId: "example.com", canVerify: false, asksPassphrase: true, passkeys: [] })).not.toHaveProperty("reply.asksPassphrase")
    expect(parseHostMessage({ id: 2, type: "passkey-assertion", credentialId: "Y3JlZA", clientDataJSON: "e30", authenticatorData: "YQ", signature: "c2ln", userHandle: "YWxleA" })?.kind).toBe("reply")
    expect(parseHostMessage({ id: 2, type: "passkey-assertion", credentialId: "Y3JlZA", clientDataJSON: "{}", authenticatorData: "YQ", signature: "c2ln", userHandle: "YWxleA" })).toBeNull()
    expect(parseHostMessage({ id: 3, type: "error", code: "cancelled", message: "x" })).toMatchObject({ reply: { code: "cancelled" } })
  })
})

describe("the page channel", () => {
  test("one offer, and only the acknowledged port carries requests", async () => {
    const posted: MessagePort[] = []
    const original = window.postMessage
    window.postMessage = ((data: unknown, _origin: string, transfer?: Transferable[]) => {
      if ((data as { deadbolt?: string })?.deadbolt === "passkey-port") posted.push(transfer![0] as MessagePort)
    }) as typeof window.postMessage
    const sent: ToBackground[] = []
    try {
      initPasskeyChannel(async <T,>(m: ToBackground) => {
        sent.push(m)
        return { fallback: true } as T
      })
    } finally {
      window.postMessage = original
    }
    expect(posted.length).toBe(1)
    const port = posted[0]
    const replies: unknown[] = []
    port.onmessage = (e) => replies.push(e.data)
    // A request before the hook's ack goes nowhere.
    port.postMessage({ id: 1, op: "get", payload: get() })
    await Bun.sleep(5)
    expect(sent).toEqual([])
    port.postMessage({ op: "ack" })
    port.postMessage({ id: 2, op: "get", payload: get() })
    port.postMessage({ id: 2, op: "cancel" })
    await Bun.sleep(5)
    expect(sent).toEqual([
      { type: "pk:get", request: 2, options: get(), allowed: false },
      { type: "pk:cancel", request: 2 },
    ])
    expect(replies).toEqual([{ id: 2, ok: true, result: { fallback: true } }])
    port.close()
  })

  test("a locked fallback is marked for the hook, the unlock reaches it, and a held autofill call whose worker stopped is asked again", async () => {
    const posted: MessagePort[] = []
    const original = window.postMessage
    window.postMessage = ((data: unknown, _origin: string, transfer?: Transferable[]) => {
      if ((data as { deadbolt?: string })?.deadbolt === "passkey-port") posted.push(transfer![0] as MessagePort)
    }) as typeof window.postMessage
    const sent: ToBackground[] = []
    // What the background answers each ask, in turn: null is a worker that went away.
    const answers: Array<HookReply | null> = []
    const now = Date.now
    let clock = now()
    Date.now = () => clock
    try {
      initPasskeyChannel(async <T,>(m: ToBackground) => {
        sent.push(m)
        // Each ask is held a while before its answer.
        if (m.type === "pk:get") clock += 60_000
        return (m.type === "pk:get" ? answers.shift() ?? null : null) as T
      })
      const port = posted[0]
      const replies: unknown[] = []
      port.onmessage = (e) => replies.push(e.data)
      port.postMessage({ op: "ack" })
      answers.push({ fallback: true, later: true })
      port.postMessage({ id: 1, op: "get", payload: get({ mediation: "conditional" }) })
      await Bun.sleep(5)
      expect(replies).toEqual([{ id: 1, ok: true, result: { fallback: true, later: true } }])
      // The unlock, from the background to this document.
      for (const l of fake.listeners) l({ type: "db:passkey-retry" }, { id: ID }, () => {})
      await Bun.sleep(5)
      expect(replies.at(-1)).toEqual({ op: "retry" })
      // Held, then the worker stopped: the next worker is asked, and its answer is the call's.
      answers.push(null, { fallback: true })
      port.postMessage({ id: 2, op: "get", payload: get({ mediation: "conditional" }) })
      await Bun.sleep(5)
      expect(sent.filter((m) => m.type === "pk:get" && m.request === 2)).toHaveLength(2)
      expect(replies.at(-1)).toEqual({ id: 2, ok: true, result: { fallback: true } })
      // A modal call, or one the page aborted meanwhile, is never asked twice.
      answers.push(null)
      port.postMessage({ id: 3, op: "get", payload: get() })
      await Bun.sleep(5)
      expect(sent.filter((m) => m.type === "pk:get" && m.request === 3)).toHaveLength(1)
      expect(replies.at(-1)).toEqual({ id: 3, ok: true, result: { fallback: true } })
      port.close()
    } finally {
      window.postMessage = original
      Date.now = now
    }
  })
  test("the content script reads the frame's Permissions Policy, per call", async () => {
    const posted: MessagePort[] = []
    const original = window.postMessage
    window.postMessage = ((data: unknown, _origin: string, transfer?: Transferable[]) => {
      if ((data as { deadbolt?: string })?.deadbolt === "passkey-port") posted.push(transfer![0] as MessagePort)
    }) as typeof window.postMessage
    const doc = document as unknown as { featurePolicy?: { allowsFeature(f: string): boolean } }
    doc.featurePolicy = { allowsFeature: (f) => f === "publickey-credentials-get" }
    const sent: ToBackground[] = []
    try {
      initPasskeyChannel(async <T,>(m: ToBackground) => {
        sent.push(m)
        return { fallback: true } as T
      })
      const port = posted[0]
      port.postMessage({ op: "ack" })
      port.postMessage({ id: 1, op: "get", payload: get() })
      port.postMessage({ id: 2, op: "create", payload: create() })
      await Bun.sleep(5)
      port.close()
    } finally {
      window.postMessage = original
      delete doc.featurePolicy
    }
    expect(sent.map((m) => "allowed" in m && m.allowed)).toEqual([true, false])
  })

  test("the hook sends credential lists whole, marking what isn't a credential id", () => {
    const id = new Uint8Array([1, 2, 3])
    const publicKey = { challenge: new Uint8Array(16), allowCredentials: [{ type: "public-key", id }, { type: "other", id }, { type: "public-key", id: "AQID" }] }
    expect(serializeGet({ publicKey }).allow).toEqual(["AQID", null, null])
    expect(serializeGet({ publicKey: { challenge: new Uint8Array(16) } }).allow).toBeUndefined()
    expect(serializeGet({ publicKey: { challenge: new Uint8Array(16), allowCredentials: 5 } }).allow).toBeNull()
    const many = Array.from({ length: 100 }, () => ({ type: "public-key", id }))
    expect(serializeCreate({ publicKey: { challenge: new Uint8Array(16), user: { id }, excludeCredentials: many } }).exclude).toHaveLength(100)
  })

  test("the hook says whether the page asked for client extension outputs Deadbolt doesn't make", () => {
    /** A public key with `extensions` as given (own keys read once here), and whether both serializers say so. */
    const at = (extensions: unknown) => {
      const publicKey = extensions === undefined ? { challenge: new Uint8Array(16) } : { challenge: new Uint8Array(16), extensions }
      return [serializeGet({ publicKey }).hasUnsupportedExtensions, serializeCreate({ publicKey: { ...publicKey, user: { id: new Uint8Array(2) } } }).hasUnsupportedExtensions]
    }
    expect(at(undefined)).toEqual([false, false])
    expect(at(null)).toEqual([false, false])
    expect(at({})).toEqual([false, false])
    // Not a dictionary: the browser's TypeError.
    for (const value of ["credProps", 5, true]) expect(at(value)).toEqual([true, true])
    // credProps is answered on both.
    expect(at({ credProps: true })).toEqual([false, false])
    // Outputs Deadbolt never makes, on either.
    for (const ask of [
      { prf: {} },
      { prf: { eval: { first: new Uint8Array(32) } } },
      { hmacCreateSecret: true },
      { hmacCreateSecret: "yes" },
      { hmacGetSecret: { salt1: new Uint8Array(32) } },
      { credBlob: new Uint8Array(4) },
      { getCredBlob: true },
      { getCredBlob: false },
      { payment: { isPayment: true } },
      // An origin only the browser can vouch for: Deadbolt would refuse the rpId.
      { remoteDesktopClientOverride: { origin: "https://example.com", sameOriginWithAncestors: true } },
    ])
      expect(at(ask)).toEqual([true, true])
    // An own key left undefined asks for nothing, and hmac-secret's `false` doesn't either.
    expect(at({ prf: undefined })).toEqual([false, false])
    expect(at({ hmacCreateSecret: false })).toEqual([false, false])
    // Optional and vendor extensions an authenticator may ignore (WebAuthn §9), of any value.
    for (const ignored of [
      { googleLegacyAppidSupport: true },
      { cableAuthentication: [{ version: 1 }] },
      { cableRegistration: {} },
      { uvm: true },
      { uvm: "true" },
      { minPinLength: 4 },
      { credentialProtectionPolicy: 3 },
      { devicePubKey: {} },
      { supplementalPubKeys: { scopes: ["device"] } },
      { txAuthSimple: "Pay?" },
      { futureExtension: 1 },
      // Keys every object inherits are names like any other.
      { toString: 1, constructor: null, hasOwnProperty: "x" },
    ])
      expect(at(ignored)).toEqual([false, false])
    // The legacy U2F AppID: a sign-in's fallback, a registration's exclusion,
    // each only a string on its own call and ignored on the other.
    expect(at({ appid: "https://www.gstatic.com/securitykey/origins.json" })).toEqual([false, false])
    expect(at({ appidExclude: "https://example.com" })).toEqual([false, false])
    for (const value of [1, true, null, {}, ["https://example.com"]]) {
      expect(at({ appid: value })).toEqual([true, false])
      expect(at({ appidExclude: value })).toEqual([false, true])
    }
    // Chrome's parseCreationOptionsFromJSON puts credProtect's default on the
    // object whether the page named it or not: no enforcement is no ask.
    expect(at({ credProps: true, enforceCredentialProtectionPolicy: false })).toEqual([false, false])
    expect(at({ credProps: true, enforceCredentialProtectionPolicy: true })).toEqual([true, true])
    expect(at({ enforceCredentialProtectionPolicy: "yes" })).toEqual([true, true])
    // A policy is honored unless enforced.
    for (const policy of ["userVerificationOptional", "userVerificationOptionalWithCredentialIDList", "userVerificationRequired"]) {
      expect(at({ credentialProtectionPolicy: policy })).toEqual([false, false])
      expect(at({ credentialProtectionPolicy: policy, enforceCredentialProtectionPolicy: false })).toEqual([false, false])
      expect(at({ credentialProtectionPolicy: policy, enforceCredentialProtectionPolicy: true })).toEqual([true, true])
    }
    // Enforcement the browser would read through the prototype is still a registration's.
    for (const enforce of [true, "yes", 1, {}])
      expect(at(Object.assign(Object.create({ enforceCredentialProtectionPolicy: enforce }), { credentialProtectionPolicy: "userVerificationRequired" }))).toEqual([false, true])
    expect(at(Object.assign(Object.create({ enforceCredentialProtectionPolicy: false }), { credentialProtectionPolicy: "userVerificationRequired" }))).toEqual([false, false])
    // An own `false` is the browser's reading: an inherited `true` under it is never read.
    expect(at(Object.assign(Object.create({ enforceCredentialProtectionPolicy: true }), { credentialProtectionPolicy: "userVerificationRequired", enforceCredentialProtectionPolicy: false }))).toEqual([false, false])
    // So is any other ask the browser reads through the prototype, or from a key that isn't enumerable.
    expect(at(Object.assign(Object.create({ prf: {} }), { googleLegacyAppidSupport: true }))).toEqual([true, true])
    expect(at(Object.defineProperty({}, "payment", { value: { isPayment: true } }))).toEqual([true, true])
    expect(at(Object.create({ hmacCreateSecret: false }))).toEqual([false, false])
    expect(at(Object.create({ largeBlob: { support: "preferred" } }))).toEqual([true, false])
    expect(at(Object.create({ appid: 1, appidExclude: 1 }))).toEqual([true, true])
    // largeBlob only as a registration's "preferred", and nothing else of it.
    expect(at({ largeBlob: { support: "preferred" } })).toEqual([true, false])
    expect(at({ largeBlob: { support: "preferred", write: undefined } })).toEqual([true, false])
    for (const value of [{ support: "required" }, { support: "preferred", read: true }, { support: "preferred", write: new Uint8Array(1) }, {}, { read: true }, [], "preferred", null])
      expect(at({ largeBlob: value })).toEqual([true, true])
    expect(at({ largeBlob: { support: "required" }, credProps: true })).toEqual([true, true])
    // The browser reads `read` and `write` through the prototype.
    for (const inherited of [{ read: true }, { write: new Uint8Array(1) }])
      expect(at({ largeBlob: Object.assign(Object.create(inherited), { support: "preferred" }) })).toEqual([true, true])
    // What can't be read here is the browser's, never a failure of this side.
    expect(at(Object.defineProperty({}, "prf", { enumerable: true, get() { throw new Error("no") } }))).toEqual([true, true])
    expect(at(Object.defineProperty({}, "appid", { enumerable: true, get() { throw new Error("no") } }))).toEqual([true, true])
    expect(at(Object.defineProperty({}, "googleLegacyAppidSupport", { enumerable: true, get() { throw new Error("no") } }))).toEqual([true, true])
    expect(at(Object.defineProperty({}, "prf", { get() { throw new Error("no") } }))).toEqual([true, true])
    expect(at({ largeBlob: Object.defineProperty({}, "support", { enumerable: true, get() { throw new Error("no") } }) })).toEqual([true, true])
    expect(at(Object.defineProperty({}, "enforceCredentialProtectionPolicy", { get() { throw new Error("no") } }))).toEqual([false, true])
    const throwing = Object.defineProperty({}, "extensions", { get() { throw new Error("boom") } })
    expect(serializeGet({ publicKey: throwing }).hasUnsupportedExtensions).toBe(true)
    expect(serializeCreate({ publicKey: Object.defineProperty({}, "extensions", { get() { throw new Error("boom") } }) }).hasUnsupportedExtensions).toBe(true)
  })

  test("the hook reports client extension outputs only for inputs Deadbolt answers", () => {
    const results = (kind: "get" | "create", extensions: unknown) => clientExtensions(kind, { challenge: new Uint8Array(16), extensions }).results
    expect(results("get", { appid: "https://www.gstatic.com/securitykey/origins.json", uvm: true, credProps: true, enforceCredentialProtectionPolicy: false })).toEqual({ appid: false })
    expect(results("get", undefined)).toEqual({})
    // Google's sign-in (accounts.google.com/v3/signin/challenge/pk/presend): its own extensions ignored, appid answered.
    const google = { appid: "https://www.gstatic.com/securitykey/origins.json", googleLegacyAppidSupport: true, cableAuthentication: [{ version: 1 }] }
    expect(clientExtensions("get", { extensions: google })).toEqual({ unsupported: false, results: { appid: false } })
    const optional = {
      credProps: true,
      googleLegacyAppidSupport: true,
      cableRegistration: {},
      uvm: true,
      minPinLength: true,
      credentialProtectionPolicy: "userVerificationOptional",
      enforceCredentialProtectionPolicy: false,
    }
    expect(clientExtensions("create", { extensions: optional })).toEqual({ unsupported: false, results: { credProps: { rk: true } } })
    // Each only on its own call.
    expect(results("get", { appidExclude: "https://example.com", largeBlob: undefined })).toEqual({})
    expect(results("create", { appid: "https://example.com" })).toEqual({})
    // An input read through the prototype, or from a key that isn't enumerable, is answered as an own one.
    const preferred = { largeBlob: { support: "preferred" } }
    expect(clientExtensions("create", { extensions: Object.create(preferred) })).toEqual({ unsupported: false, results: { largeBlob: { supported: false } } })
    expect(clientExtensions("create", { extensions: Object.defineProperty({}, "largeBlob", { value: preferred.largeBlob }) })).toEqual({
      unsupported: false,
      results: { largeBlob: { supported: false } },
    })
    expect(results("create", Object.create({ credProps: true, appidExclude: "https://example.com" }))).toEqual({ credProps: { rk: true }, appidExclude: false })
    expect(results("get", Object.create({ appid: "https://example.com" }))).toEqual({ appid: false })
    expect(results("create", { credProps: true, appidExclude: "https://example.com", largeBlob: { support: "preferred" }, credentialProtectionPolicy: "userVerificationOptional", enforceCredentialProtectionPolicy: false, uvm: true, minPinLength: true })).toEqual({
      credProps: { rk: true },
      appidExclude: false,
      largeBlob: { supported: false },
    })
    // A credProps ask that's falsy asks for nothing.
    expect(results("create", { credProps: false })).toEqual({})
    // A call Deadbolt doesn't answer reports nothing, whatever else it named.
    expect(results("get", { appid: "https://example.com", prf: {} })).toEqual({})
    expect(results("create", { credProps: true, largeBlob: { support: "required" } })).toEqual({})
    expect(results("create", { credProps: true, credentialProtectionPolicy: "userVerificationRequired", enforceCredentialProtectionPolicy: true })).toEqual({})
    expect(clientExtensions("get", Object.defineProperty({}, "extensions", { get() { throw new Error("boom") } })).results).toEqual({})
    // Each unsupported answer is its own: one caller's change reaches no other.
    const first = clientExtensions("get", { extensions: { prf: {} } })
    first.results.prf = { enabled: true }
    expect(clientExtensions("create", { extensions: { prf: {} } })).toEqual({ unsupported: true, results: {} })
    // Given a reading, the serializers use it and read the page's extensions no more.
    const publicKey = Object.defineProperty({ challenge: new Uint8Array(16), user: { id: new Uint8Array(2) } }, "extensions", { get() { throw new Error("read again") } })
    expect(serializeGet({ publicKey }, { unsupported: false, results: {} }).hasUnsupportedExtensions).toBe(false)
    expect(serializeCreate({ publicKey }, { unsupported: false, results: {} }).hasUnsupportedExtensions).toBe(false)
  })

  test("the hook reads each of the page's extension members once, own or inherited", () => {
    for (const kind of ["get", "create"] as const) {
      const reads: PropertyKey[] = []
      // Own keys the prototype pass also knows, and must skip: the own `prf: undefined` shadows the inherited ask.
      const own = {
        appid: "https://example.com",
        googleLegacyAppidSupport: true,
        credProps: true,
        hmacCreateSecret: false,
        enforceCredentialProtectionPolicy: false,
        prf: undefined,
        ...(kind === "create" ? { largeBlob: { support: "preferred" } } : {}),
      }
      const target = Object.assign(Object.create({ prf: {}, largeBlob: undefined }), own)
      const extensions = new Proxy(target, {
        get(t, key, receiver) {
          reads.push(key)
          return Reflect.get(t, key, receiver)
        },
      })
      expect(clientExtensions(kind, { extensions })).toEqual({
        unsupported: false,
        results: kind === "get" ? { appid: false } : { credProps: { rk: true }, largeBlob: { supported: false } },
      })
      expect(reads.length).toBe(new Set(reads).size)
      expect(reads).toEqual(expect.arrayContaining([...Object.keys(own), "payment", "largeBlob", "remoteDesktopClientOverride"]))
    }
  })

  test("the hook keeps the first offered port, and the page never sees it", async () => {
    await import("../src/passkey-hook")
    const offer = () => {
      const channel = new MessageChannel()
      const acks: unknown[] = []
      channel.port1.onmessage = (e) => acks.push(e.data)
      const ev = new MessageEvent("message", { data: { deadbolt: "passkey-port" }, source: window, ports: [channel.port2] })
      Object.defineProperty(ev, "isTrusted", { value: true })
      window.dispatchEvent(ev)
      return { acks, channel }
    }
    const seen: unknown[] = []
    const page = (e: MessageEvent) => seen.push(e.data)
    window.addEventListener("message", page)
    try {
      const first = offer()
      // A page offering its own port afterwards gets no ack.
      const second = offer()
      await Bun.sleep(5)
      expect(first.acks).toEqual([{ op: "ack" }])
      expect(second.acks).toEqual([])
      expect(seen).toEqual([{ deadbolt: "passkey-port" }])
      first.channel.port1.close()
      second.channel.port1.close()
    } finally {
      window.removeEventListener("message", page)
    }
  })
})

describe("L3 capabilities and signals", () => {
  test("capabilities follow provider readiness and reject foreign frames", async () => {
    expect(await passkeys.handle({ type: "pk:capabilities" }, pageSender())).toEqual({ ready: true })
    expect(await passkeys.handle({ type: "pk:capabilities" }, pageSender({ id: "another-extension" }))).toEqual({ ready: false })
    h.host.status = { state: "locked" }
    expect(await passkeys.handle({ type: "pk:capabilities" }, pageSender())).toEqual({ ready: false })
  })

  test("signals validate the origin and canonical ids, and do not wait for vault work", async () => {
    const signal = { kind: "unknown", rpId: "example.com", credentialId: "Y3JlZA" }
    h.host.send = () => new Promise(() => {})
    expect(await passkeys.handle({ type: "pk:signal", options: signal }, pageSender())).toEqual({})
    expect(await passkeys.handle({ type: "pk:signal", options: { ...signal, rpId: "example.net" } }, pageSender())).toMatchObject({ error: { name: "SecurityError" } })
    for (const credentialId of ["", "Y3JlZA==", "Y3JlZB", "Y3JlZA!"]) {
      expect(await passkeys.handle({ type: "pk:signal", options: { ...signal, credentialId } }, pageSender())).toMatchObject({ error: { name: "TypeError" } })
    }
  })

  test("Signal RP failures preserve incognito and native related-origin fallback", async () => {
    const signal = { kind: "unknown", rpId: "other.com", credentialId: "Y3JlZA" }
    const incognito = pageSender({ tab: { id: 1, incognito: true } as chrome.tabs.Tab })
    expect(await passkeys.handle({ type: "pk:signal", options: signal }, incognito)).toEqual({ fallback: true })
    // The page's own rpId resolves without a native signal to vouch for it, and Deadbolt keeps nothing.
    expect(await passkeys.handle({ type: "pk:signal", options: { ...signal, rpId: "example.com" } }, incognito)).toEqual({})
    expect(await passkeys.handle({ type: "pk:signal", options: signal }, pageSender({ origin: "null" }))).toMatchObject({ error: { name: "SecurityError" } })
    expect(await passkeys.handle({ type: "pk:signal", options: { ...signal, rpId: "a".repeat(254) } }, pageSender())).toMatchObject({ error: { name: "SecurityError" } })
    h.host.status = { state: "locked" }
    expect(await passkeys.handle({ type: "pk:signal", options: signal }, pageSender())).toEqual({ fallback: true })
    h.host.status = { state: "ready", version: "0.0.0" }
    h.host.capabilities = []
    expect(await passkeys.handle({ type: "pk:signal", options: signal }, pageSender())).toEqual({ fallback: true })
    expect(h.requests).toEqual([])
  })

  test("Signal detail limits count UTF-8 bytes, not JavaScript characters", async () => {
    const signal = { kind: "details", rpId: "example.com", userId: "YQ", name: "é".repeat(512), displayName: "" }
    const signals = () => h.requests.filter((r) => r.type === "passkey-signal").length
    expect(await passkeys.handle({ type: "pk:signal", options: signal }, pageSender())).toEqual({})
    expect(signals()).toBe(1)
    for (const field of ["name", "displayName"]) {
      expect(await passkeys.handle({ type: "pk:signal", options: { ...signal, [field]: "é".repeat(513) } }, pageSender())).toEqual({})
    }
    expect(signals()).toBe(1)
  })

  test("valid signals past what Deadbolt stores are the browser's alone, never a TypeError", async () => {
    const unknown = { kind: "unknown", rpId: "example.com", credentialId: "a".repeat(1400) }
    const accepted = { kind: "accepted", rpId: "example.com", userId: "YQ", allAcceptedCredentialIds: Array(65).fill("Y3JlZA") }
    const longUser = { kind: "accepted", rpId: "example.com", userId: "a".repeat(88), allAcceptedCredentialIds: [] }
    for (const options of [unknown, accepted, longUser])
      expect(await passkeys.handle({ type: "pk:signal", options }, pageSender())).toEqual({})
    expect(h.requests).toEqual([])
    // Another site's rpId is still refused.
    expect(await passkeys.handle({ type: "pk:signal", options: { ...unknown, rpId: "example.net" } }, pageSender())).toMatchObject({ error: { name: "SecurityError" } })
  })

  test("canonical base64url matches atob/btoa for all trailing chars and bounds oversized signal inputs", async () => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    const refCanonical = (v: string) => {
      try {
        return btoa(atob(v.replace(/-/g, "+").replace(/_/g, "/"))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") === v
      } catch {
        return false
      }
    }
    for (const prefix of ["", "A", "AA", "AAA"]) {
      for (const ch of alphabet) {
        const id = prefix + ch
        const res = await passkeys.handle({ type: "pk:signal", options: { kind: "unknown", rpId: "example.com", credentialId: id } }, pageSender())
        if (refCanonical(id)) expect(res).toEqual({})
        else expect(res).toMatchObject({ error: { name: "TypeError" } })
      }
    }
    // Oversized credentialId / userId / array length / total length fail fast with TypeError without decoding.
    expect(await passkeys.handle({ type: "pk:signal", options: { kind: "unknown", rpId: "example.com", credentialId: "A".repeat((1 << 16) + 4) } }, pageSender())).toMatchObject({ error: { name: "TypeError" } })
    expect(await passkeys.handle({ type: "pk:signal", options: { kind: "accepted", rpId: "example.com", userId: "YQ", allAcceptedCredentialIds: Array(1025).fill("Y3JlZA") } }, pageSender())).toMatchObject({ error: { name: "TypeError" } })
    expect(await passkeys.handle({ type: "pk:signal", options: { kind: "accepted", rpId: "example.com", userId: "YQ", allAcceptedCredentialIds: Array(10).fill("A".repeat(40_000)) } }, pageSender())).toMatchObject({ error: { name: "TypeError" } })
  })

  test("direct and enterprise attestation fall back without listing or saving", async () => {
    for (const attestation of ["direct", "enterprise"]) {
      expect(await call("create", pageSender(), 1, create({ attestation }))).toEqual({ fallback: true })
    }
    expect(h.requests).toEqual([])
  })
})

describe("modal ceremony ownership", () => {
  test("only the bound extension document can choose, and popup choice retires the surface", async () => {
    const pending = call("create", pageSender(), 1, create())
    const prompt = await prompted()
    await tick()
    const token = fake.delivered.find(x => x.message.type === "db:passkey-surface")!.message.token as string
    const menu = menuSender()
    expect(await passkeys.surface.load(token, pageSender(), "https://www.example.com")).toBeNull()
    expect(await passkeys.surface.load(token, menu, "https://evil.example")).toBeNull()
    expect(await passkeys.surface.load(token, menu, "https://www.example.com")).toEqual({ kind: "passkey", prompt })
    expect(await passkeys.surface.load(token, menuSender({ documentId: "replacement" }), "https://www.example.com")).toBeNull()
    expect(await passkeys.surface.answer(token, pageSender(), { action: "save" })).toEqual({ ok: false })
    expect(await passkeys.surface.answer(token, menuSender({ documentId: "replacement" }), { action: "save" })).toEqual({ ok: false })
    expect(passkeys.surface.closed(token, pageSender({ documentId: "old-document" }), true)).toBe(false)
    expect(opened).toEqual([])
    await passkeys.choose(1, prompt.id, { action: "cancel" })
    expect(await pending).toMatchObject({ error: { name: "NotAllowedError" } })
    expect(passkeys.surface.owns(token)).toBe(false)
    expect(fake.sent).toContainEqual({ type: "pk:changed", tabId: 1 })
    expect(await passkeys.surface.answer(token, menu, { action: "save" })).toEqual({ ok: false })
  })

  test("losing the surface offers the popup, but Escape cancels the ceremony", async () => {
    for (const dismissed of [false, true]) {
      const pending = call("create", pageSender(), dismissed ? 2 : 1, create())
      const prompt = await prompted()
      await tick()
      const token = fake.delivered.filter(x => x.message.type === "db:passkey-surface").at(-1)!.message.token as string
      expect(passkeys.surface.closed(token, pageSender(), dismissed)).toBe(true)
      if (!dismissed) {
        expect(opened).toEqual([1])
        await passkeys.choose(1, prompt.id, { action: "cancel" })
      }
      expect(await pending).toMatchObject({ error: { name: "NotAllowedError" } })
    }
    expect(kinds().filter(k => k === "passkey-create")).toEqual([])
  })
})

describe("native agent passkeys", () => {
  const probe = {
    step: "passkey-probe", request: "90".repeat(16), watcher: "65".repeat(16),
    origin: "https://www.example.com", rp_id: "example.com",
  } as const

  async function reserve(): Promise<Extract<BrowserLogin, { step: "passkey-go" }>> {
    h.host.capabilities.push("agent-passkey")
    await passkeys.agentStep(probe)
    const reply = h.requests.at(-1)
    if (reply?.type !== "login-report" || reply.report.kind !== "passkey-candidate" || reply.report.candidate.state !== "one")
      throw new Error("expected a reserved modal passkey")
    const { pin, nonce, options } = reply.report.candidate
    expect(options).toEqual({ challenge: CHALLENGE, allowCredentials: ["Y3JlZA"], userVerification: "preferred" })
    return { step: "passkey-go", request: probe.request, pin, nonce, ref: REF, grant: "f1".repeat(16) }
  }

  const modal = (id: number) => call("get", pageSender(), id, get({ rpId: "example.com", allow: ["Y3JlZA"] }))

  let hookCopies = 0
  async function agentPage(action: (message: ToBackground) => Promise<unknown>, hidden = false, signal?: AbortSignal) {
    class CredentialsContainer {
      async get(_options: CredentialRequestOptions): Promise<Credential | null> {
        throw new Error("unexpected native WebAuthn fallback")
      }
    }
    const globals = globalThis as { CredentialsContainer?: unknown }
    const originalContainer = globals.CredentialsContainer
    const originalPost = window.postMessage
    const overrides: Array<[object, string, unknown]> = [
      [window, "isSecureContext", true],
      [document, "featurePolicy", { allowsFeature: (name: string) => name === "publickey-credentials-get" }],
      [document, "hidden", hidden],
      [document, "visibilityState", hidden ? "hidden" : "visible"],
      [document, "hasFocus", () => !hidden],
    ]
    const originals = overrides.map(([object, key]) => Object.getOwnPropertyDescriptor(object, key))
    for (const [object, key, value] of overrides) Object.defineProperty(object, key, { configurable: true, value })
    let port: MessagePort | undefined
    const replies: unknown[] = []
    const close = () => {
      port?.close()
      overrides.forEach(([object, key], index) => {
        const original = originals[index]
        if (original) Object.defineProperty(object, key, original)
        else Reflect.deleteProperty(object, key)
      })
    }
    window.postMessage = ((data: unknown, _origin: string, transfer?: Transferable[]) => {
      port = transfer![0] as MessagePort
      port.addEventListener("message", (event) => replies.push(event.data))
      const event = new MessageEvent("message", { data, source: window, ports: [port] })
      Object.defineProperty(event, "isTrusted", { value: true })
      window.dispatchEvent(event)
    }) as typeof window.postMessage
    globals.CredentialsContainer = CredentialsContainer
    try {
      const path = `../src/passkey-hook.ts?agent=${++hookCopies}`
      await import(path)
      initPasskeyChannel(async <T,>(message: ToBackground) => await action(message) as T)
      const result = new CredentialsContainer().get({
        publicKey: { challenge: Uint8Array.from(atob(CHALLENGE + "=="), (c) => c.charCodeAt(0)), rpId: "example.com",
          allowCredentials: [{ type: "public-key", id: new TextEncoder().encode("cred") }] },
        signal,
      })
      return { result, replies, close }
    } catch (error) {
      close()
      throw error
    } finally {
      if (originalContainer === undefined) delete globals.CredentialsContainer
      else globals.CredentialsContainer = originalContainer
      window.postMessage = originalPost
    }
  }

  const report = () => h.requests.findLast((r) => r.type === "login-report" && r.report.kind === "passkey-result")
  const commit = () => passkeys.navigated({ tabId: 1, frameId: 0, documentId: "replacement" })

  test.each(["immediate navigation", "hidden tab"] as const)("brokered page delivery succeeds with %s", async (scenario) => {
    const hidden = scenario === "hidden tab"
    if (hidden) {
      fake.tabs[1]!.active = false
      fake.tabs[2] = { active: true, windowId: 7 }
    }
    const sender = pageSender({ tab: { ...fake.tabs[1], id: 1, incognito: false } as chrome.tabs.Tab })
    const page = await agentPage((message) => passkeys.handle(message, sender), hidden)
    const result = page.result.then((assertion) => {
      if (!hidden) {
        passkeys.agentNavigation(1, 0)
        commit()
      }
      return assertion
    })
    try {
      await prompted()
      const go = await reserve()
      const redeem = passkeys.agentStep(go)
      expect(await result).toMatchObject({ id: "Y3JlZA", type: "public-key" })
      await redeem
      expect(report()).toMatchObject({ report: { state: "asserted" } })
      expect(page.replies).toEqual([{ id: 1, ok: true, result: expect.objectContaining({ credentialId: "Y3JlZA" }) }])
      expect(fake.updatedTabs).toEqual([])
      expect(fake.updatedWindows).toEqual([])
    } finally {
      page.close()
    }
  })

  test.each(["before navigate", "commit", "tab close", "wrong token", "null confirmation", "rejected confirmation", "dropped receipt", "lost reply"] as const)("withholds the assertion on %s", async (event) => {
    const page = await agentPage(async (message) => {
      if (message.type !== "pk:delivered") return passkeys.handle(message, pageSender())
      if (event === "before navigate") passkeys.agentNavigation(1, 0)
      if (event === "commit") commit()
      if (event === "tab close") passkeys.forgetTab(1)
      if (event === "null confirmation") return null
      if (event === "rejected confirmation") throw new Error("worker disconnected")
      if (event === "dropped receipt") return new Promise(() => {})
      const confirmed = await passkeys.handle(event === "wrong token" ? { ...message, token: "wrong" } : message, pageSender())
      if (event === "lost reply") return new Promise(() => {})
      return confirmed
    })
    const result = page.result.catch((error: unknown) => error)
    try {
      await prompted()
      await passkeys.agentStep(await reserve())
      expect(await result).toMatchObject({ name: "NotAllowedError" })
      expect(page.replies).toEqual([{ id: 1, ok: false, error: { name: "NotAllowedError", message: expect.any(String) } }])
      expect(report()).toMatchObject({ report: { state: event === "lost reply" ? "asserted" : "refused" } })
    } finally {
      page.close()
    }
  })

  test("an abort while confirmation is in flight discards the assertion", async () => {
    const abort = new AbortController()
    const receipt = Promise.withResolvers<void>()
    const confirmation = Promise.withResolvers<void>()
    const cancelled = Promise.withResolvers<void>()
    const page = await agentPage(async (message) => {
      const reply = await passkeys.handle(message, pageSender())
      if (message.type === "pk:cancel") cancelled.resolve()
      if (message.type === "pk:delivered") {
        receipt.resolve()
        await confirmation.promise
      }
      return reply
    }, false, abort.signal)
    const result = page.result.catch((error: unknown) => error)
    try {
      await prompted()
      const redeem = passkeys.agentStep(await reserve())
      await receipt.promise
      abort.abort()
      await cancelled.promise
      confirmation.resolve()
      expect(await result).toMatchObject({ name: "AbortError" })
      await redeem
      await tick()
      expect(page.replies).toEqual([])
    } finally {
      confirmation.resolve()
      page.close()
    }
  })

  test("sending an assertion without an isolated receipt times out refused", async () => {
    const page = modal(48)
    await prompted()
    const redeem = passkeys.agentStep(await reserve())
    expect(await page).toHaveProperty("delivery")
    expect(report()).toBeUndefined()
    await redeem
    expect(report()).toMatchObject({ report: { state: "refused" } })
  })

  test("reserves a live modal, blocks stale popup clicks, and reports only after the pinned receipt", async () => {
    const page = modal(41)
    await tick()
    const prompt = passkeys.prompt(1)!
    const go = await reserve()
    expect(passkeys.prompt(1)).toBeUndefined()
    expect(await passkeys.choose(1, prompt.id, { action: "use", ref: REF })).toEqual({ ok: false })

    const first = passkeys.agentStep(go)
    await passkeys.agentStep(go)
    const answer = await page
    if (!("credential" in answer) || !answer.delivery) throw new Error("expected a delivered assertion")
    expect(h.requests.filter((r) => r.type === "passkey-redeem")).toHaveLength(1)
    expect(h.requests.filter((r) => r.type === "login-report")).toHaveLength(1)

    expect(await passkeys.handle({ type: "pk:delivered", request: 41, token: answer.delivery }, pageSender({ documentId: "wrong" }))).toBe(false)
    expect(await passkeys.handle({ type: "pk:delivered", request: 41, token: answer.delivery }, pageSender())).toBe(true)
    await first
    expect(h.requests.at(-1)).toMatchObject({ type: "login-report", report: { kind: "passkey-result", state: "asserted" } })
  })

  test("a remote approval can redeem after 60 seconds within the ceremony deadline", async () => {
    let now = 0
    passkeys = new Passkeys(h.host, { openPopup: async () => {}, now: () => now })
    mock.timers.enable({ apis: ["setTimeout"] })
    try {
      const page = call("get", pageSender(), 49, get({ rpId: "example.com", allow: ["Y3JlZA"], timeout: 150_000 }))
      await new Promise<void>((resolve) => setImmediate(resolve))
      const go = await reserve()

      now = 61_000
      mock.timers.tick(now)
      const redeem = passkeys.agentStep(go)
      const answer = await page
      if (!("credential" in answer) || !answer.delivery) throw new Error("expected a delivered assertion after 60 seconds")
      expect(await passkeys.handle({ type: "pk:delivered", request: 49, token: answer.delivery }, pageSender())).toBe(true)
      await redeem
      expect(report()).toMatchObject({ report: { state: "asserted" } })
    } finally {
      passkeys.cancelFrom(pageSender(), 49)
      mock.timers.reset()
    }
  })

  test("a signed assertion for a different challenge is refused", async () => {
    h.answers.wrongChallenge = true
    const page = modal(42)
    await tick()
    const go = await reserve()
    await passkeys.agentStep(go)
    expect(await page).toMatchObject({ error: { name: "NotAllowedError" } })
    expect(h.requests.at(-1)).toMatchObject({ type: "login-report", report: { kind: "passkey-result", state: "refused" } })
  })

  test.each(["abort", "navigate", "cancel", "screen lock"] as const)("a reserved ceremony cannot be replaced or redeemed after %s", async (event) => {
    const page = modal(43)
    await tick()
    const go = await reserve()
    if (event === "abort") passkeys.cancelFrom(pageSender(), 43)
    if (event === "navigate") passkeys.agentNavigation(1, 0)
    if (event === "screen lock") passkeys.cancelAgentPasskeys()
    if (event === "cancel") {
      await passkeys.agentStep({ step: "cancel", request: go.request })
      expect(passkeys.prompt(1)?.kind).toBe("get")
      passkeys.cancelFrom(pageSender(), 43)
    }
    expect(await page).toHaveProperty("error")
    const replacement = modal(44)
    await tick()
    await passkeys.agentStep(go)
    expect(h.requests.filter((r) => r.type === "passkey-redeem")).toHaveLength(0)
    expect(passkeys.prompt(1)?.kind).toBe("get")
    passkeys.cancelFrom(pageSender(), 44)
    await replacement
  })

  test("a lost preflight acknowledgement ends the reserved call", async () => {
    h.host.capabilities.push("agent-passkey")
    h.answers.lostReport = true
    const page = modal(46)
    await tick()
    const prompt = passkeys.prompt(1)!
    await passkeys.agentStep(probe)
    expect(await page).toMatchObject({ error: { name: "NotAllowedError" } })
    expect(await passkeys.choose(1, prompt.id, { action: "use", ref: REF })).toEqual({ ok: false })
  })

  test("losing the native port ends a reserved ceremony and ignores a later grant", async () => {
    const port = new NativePort(false, ["passkeys", "agent-passkey"])
    const host = new Host(() => port as unknown as chrome.runtime.Port, () => "31".repeat(32))
    Object.assign(chrome.webNavigation, { onCommitted: { addListener() {} } })
    Object.assign(chrome.tabs, { onRemoved: { addListener() {} } })
    passkeys = new Passkeys(host, { openPopup: async () => {} })
    passkeys.listen()
    const page = modal(47)
    await prompted()
    const reserving = passkeys.agentStep(probe)
    await tick()
    const message = port.sent.at(-1)!
    expect(message.report.candidate.state).toBe("one")
    port.push({ id: message.id, type: "login-report" })
    await reserving
    port.exit()
    expect(await page).toMatchObject({ error: { name: "NotAllowedError" } })
    await passkeys.agentStep({
      step: "passkey-go", request: probe.request, pin: message.report.candidate.pin, nonce: message.report.candidate.nonce,
      ref: REF, grant: "11".repeat(16),
    })
    expect(port.sent.filter((m) => m.type === "passkey-redeem")).toHaveLength(0)
  })

  test("no pre-arming while no modal exists or a conditional call waits", async () => {
    h.host.capabilities.push("agent-passkey")
    await passkeys.agentStep(probe)
    expect(h.requests.at(-1)).toMatchObject({ report: { candidate: { state: "none" } } })
    const conditional = call("get", pageSender(), 45, get({ rpId: "example.com", mediation: "conditional" }))
    await tick()
    await passkeys.agentStep(probe)
    expect(h.requests.at(-1)).toMatchObject({ report: { candidate: { state: "none" } } })
    passkeys.cancelFrom(pageSender(), 45)
    await conditional
  })
})
