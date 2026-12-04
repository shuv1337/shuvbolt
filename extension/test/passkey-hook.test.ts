// The page-world hook over a fake navigator.credentials: what the extension
// and the browser's own flow each get from the page's options.
import { afterEach, expect, test } from "bun:test"

const CHALLENGE = new Uint8Array(16)
const id = (n: number) => new Uint8Array([n, n >> 8, 7])
const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")

/** What the browser's WebAuthn read from the options: every list, as WebIDL reads a sequence. */
type Seen = { kind: string; allow?: unknown[]; exclude?: unknown[]; params?: unknown[]; user?: unknown; signal?: unknown }
function read(list: unknown) {
  if (list === undefined) return undefined
  if (typeof list !== "object" || list === null || typeof (list as Iterable<unknown>)[Symbol.iterator] !== "function") throw new TypeError("not a sequence")
  return Array.from(list as Iterable<unknown>)
}

// happy-dom has no isSecureContext; the page is https.
Object.defineProperty(window, "isSecureContext", { value: true, configurable: true })

let copies = 0
const copiesListening: Array<() => MessagePort> = []
// Each copy takes the first port offered after it loads; offer every copy
// one, so none takes a later test's.
afterEach(() => {
  for (const offer of copiesListening.splice(0)) offer().close()
})
/** A fresh copy of the hook, as a page gets it, over a fake CredentialsContainer and PublicKeyCredential (or `pkc`). */
async function hooked(pkc?: unknown) {
  const native: Seen[] = []
  class CredentialsContainer {
    async get(o: any) {
      native.push({ kind: "get", allow: read(o.publicKey.allowCredentials), signal: o.signal })
      return "native"
    }
    async create(o: any) {
      native.push({ kind: "create", exclude: read(o.publicKey.excludeCredentials), params: read(o.publicKey.pubKeyCredParams), user: o.publicKey.user })
      return "native"
    }
  }
  // The browser's own capability answers, as Chromium gives them without a platform authenticator (Linux).
  const probes: string[] = []
  class PublicKeyCredential {
    static async isUserVerifyingPlatformAuthenticatorAvailable() {
      probes.push("uvpa")
      return false
    }
    static async isConditionalMediationAvailable() {
      probes.push("conditional")
      return false
    }
    static async getClientCapabilities() {
      probes.push("capabilities")
      return { conditionalCreate: false, hybridTransport: true, userVerifyingPlatformAuthenticator: false }
    }
  }
  const g = globalThis as { CredentialsContainer?: unknown; PublicKeyCredential?: unknown }
  const browserPKC = g.PublicKeyCredential
  g.CredentialsContainer = CredentialsContainer
  g.PublicKeyCredential = pkc ?? PublicKeyCredential
  // A query makes a new module instance; the hook installs on load.
  const path = `../src/passkey-hook.ts?copy=${++copies}`
  await import(path)
  delete g.CredentialsContainer
  if (browserPKC === undefined) delete g.PublicKeyCredential
  else g.PublicKeyCredential = browserPKC
  const offer = () => {
    const channel = new MessageChannel()
    window.dispatchEvent(new MessageEvent("message", { data: { deadbolt: "passkey-port" }, source: window, ports: [channel.port2] }))
    return channel.port1
  }
  copiesListening.push(offer)
  return { credentials: new CredentialsContainer(), native, offer, PublicKeyCredential: PublicKeyCredential as any, probes }
}

/** Answers every call on `port` with a credential Deadbolt made. */
function answering(port: MessagePort) {
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    const bytes = (n: number) => b64(new Uint8Array(n))
    const result =
      e.data.op === "create"
        ? { credentialId: b64(id(1)), clientDataJSON: bytes(8), authenticatorData: bytes(37), publicKey: bytes(91), attestationObject: bytes(16) }
        : { credentialId: b64(id(1)), clientDataJSON: bytes(8), authenticatorData: bytes(37), signature: bytes(70), userHandle: b64(id(9)) }
    port.postMessage({ id: e.data.id, ok: true, result })
  }
}

/** Runs `body` with the page on plain http. */
async function insecure<T>(body: () => Promise<T>): Promise<T> {
  Object.defineProperty(window, "isSecureContext", { value: false, configurable: true })
  try {
    return await body()
  } finally {
    Object.defineProperty(window, "isSecureContext", { value: true, configurable: true })
  }
}

/** A list that can be read once, as a page's generator. */
function once<T>(items: T[]) {
  const reads = { count: 0 }
  const list = (function* () {
    reads.count++
    yield* items
  })()
  return { list, reads }
}

const descriptors = (n: number) => Array.from({ length: n }, (_, i) => ({ type: "public-key", id: id(i) }))
const user = { id: id(9), name: "alex", displayName: "Alex" }

test("with the channel down, the browser gets every entry of a list the page could read only once", async () => {
  const { credentials, native } = await hooked()
  const allow = once(descriptors(65))
  const exclude = once(descriptors(3))
  const params = once([{ type: "public-key", alg: -257 }])
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, allowCredentials: allow.list } })).toBe("native")
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: params.list, excludeCredentials: exclude.list } })).toBe("native")
  expect(native).toEqual([
    { kind: "get", allow: descriptors(65), signal: undefined },
    { kind: "create", exclude: descriptors(3), params: [{ type: "public-key", alg: -257 }], user },
  ])
  expect([allow.reads.count, exclude.reads.count, params.reads.count]).toEqual([1, 1, 1])
})

test("the extension and the browser get the same once-read list, whole", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  const asked: any[] = []
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    asked.push(e.data)
    port.postMessage({ id: e.data.id, ok: true, result: { fallback: true } })
  }
  const allow = once(descriptors(65))
  const exclude = once([{ type: "public-key", id: id(1) }, { type: "future", id: id(2) }])
  const params = once([{ type: "public-key", alg: -7 }, { type: "other", alg: -7 }])
  const signal = new AbortController().signal
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, allowCredentials: allow.list }, signal })).toBe("native")
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: params.list, excludeCredentials: exclude.list } })).toBe("native")
  port.close()
  expect(asked.map((m) => m.op)).toEqual(["get", "create"])
  expect(asked[0].payload.allow).toEqual(descriptors(65).map((d) => b64(d.id)))
  expect(asked[1].payload.exclude).toEqual([b64(id(1)), null])
  expect(asked[1].payload.algorithms).toEqual([-7, null])
  // The browser's flow after Deadbolt passed: the same entries, and the page's own signal.
  expect(native).toEqual([
    { kind: "get", allow: descriptors(65), signal },
    {
      kind: "create",
      exclude: [{ type: "public-key", id: id(1) }, { type: "future", id: id(2) }],
      params: [{ type: "public-key", alg: -7 }, { type: "other", alg: -7 }],
      user,
    },
  ])
  expect([allow.reads.count, exclude.reads.count, params.reads.count]).toEqual([1, 1, 1])
})

test("the hook decodes client data containing a 64 KiB challenge", async () => {
  const { credentials, offer } = await hooked()
  const port = offer()
  const challenge = new Uint8Array(64 * 1024)
  const clientData = JSON.stringify({
    type: "webauthn.get", challenge: "A".repeat(87_382), origin: "https://example.com", crossOrigin: false,
  })
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    port.postMessage({
      id: e.data.id,
      ok: true,
      result: {
        credentialId: "AQID", clientDataJSON: btoa(clientData).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
        authenticatorData: "YWQ", signature: "c2ln",
      },
    })
  }
  try {
    const credential = await credentials.get({ publicKey: { challenge } }) as unknown as PublicKeyCredential
    expect(new TextDecoder().decode(credential.response.clientDataJSON)).toBe(clientData)
  } finally {
    port.close()
  }
})

test("the page's abort listener goes when the call settles, and still ends it while it runs", async () => {
  const { credentials, offer } = await hooked()
  const port = offer()
  const asked: any[] = []
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    asked.push(e.data)
  }
  const listeners = new Set<() => void>()
  const pageSignal = () => ({
    aborted: false,
    reason: undefined as unknown,
    addEventListener: (_: string, listener: () => void) => void listeners.add(listener),
    removeEventListener: (_: string, listener: () => void) => void listeners.delete(listener),
  })
  // Still running: the page's abort ends it, and the extension is told to cancel.
  const signal = pageSignal()
  const running = credentials.get({ publicKey: { challenge: CHALLENGE }, signal })
  // The port hears it at once; the page's signal is held from the call's start.
  expect(listeners.size).toBe(1)
  await Bun.sleep(5)
  expect(asked.map((m) => m.op)).toEqual(["get"])
  signal.aborted = true
  for (const listener of [...listeners]) listener()
  expect(await running.catch((e: Error) => e.name)).toBe("AbortError")
  await Bun.sleep(5)
  expect(asked.map((m) => m.op)).toEqual(["get", "cancel"])
  // Settled by an answer: nothing of the page's signal stays behind, for a get or a create.
  port.onmessage = (e) => {
    if (e.data.op !== "ack") port.postMessage({ id: e.data.id, ok: true, result: { fallback: true } })
  }
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE }, signal: pageSignal() })).toBe("native")
  expect(listeners.size).toBe(0)
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [] }, signal: pageSignal() })).toBe("native")
  expect(listeners.size).toBe(0)
  port.close()
})

test("a page's extensions getter that throws never fails a passkey Deadbolt made", async () => {
  const { credentials, offer } = await hooked()
  const port = offer()
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    port.postMessage({
      id: e.data.id,
      ok: true,
      result: {
        credentialId: "AQID",
        clientDataJSON: b64(new Uint8Array([123, 125])),
        attestationObject: "YW8",
        authenticatorData: "YWQ",
        publicKey: "cGs",
      },
    })
  }
  const publicKey = Object.defineProperty({ challenge: CHALLENGE, user, pubKeyCredParams: [] }, "extensions", {
    get() {
      throw new Error("the page's own getter")
    },
  })
  const cred = (await credentials.create({ publicKey })) as unknown as PublicKeyCredential
  expect(cred.id).toBe("AQID")
  // Nothing of credProps was read, so nothing claims it.
  expect(cred.getClientExtensionResults()).toEqual({})
  // And with credProps itself throwing, the same.
  const credProps = Object.defineProperty({}, "credProps", {
    enumerable: true,
    get() {
      throw new Error("the page's own getter")
    },
  })
  const again = (await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [], extensions: credProps } })) as unknown as PublicKeyCredential
  expect(again.getClientExtensionResults()).toEqual({})
  port.close()
})

test("options the hook can't read are the browser's to refuse", async () => {
  const { credentials, native } = await hooked()
  const boom = new Error("page iterator threw")
  const throwing = {
    *[Symbol.iterator]() {
      yield { type: "public-key", id: id(1) }
      throw boom
    },
  }
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, allowCredentials: throwing } }).catch((e: unknown) => e)).toBe(boom)
  expect(native).toEqual([])
  // Not iterable, or not an object: passed on as given, for the browser's TypeError.
  for (const allowCredentials of [{ length: 1, 0: { type: "public-key", id: id(1) } }, "AQID", 5]) expect(await credentials.get({ publicKey: { challenge: CHALLENGE, allowCredentials } }).catch((e: unknown) => e)).toBeInstanceOf(TypeError)
})

test("a page can assign over a Deadbolt credential's methods, not its fields, as on a browser's", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  port.onmessage = (e) => {
    if (e.data.op === "ack") return
    const bytes = (n: number) => b64(new Uint8Array(n))
    const result =
      e.data.op === "create"
        ? { credentialId: b64(id(1)), clientDataJSON: bytes(8), authenticatorData: bytes(37), publicKey: bytes(91), attestationObject: bytes(16) }
        : { credentialId: b64(id(1)), clientDataJSON: bytes(8), authenticatorData: bytes(37), signature: bytes(70), userHandle: b64(id(9)) }
    port.postMessage({ id: e.data.id, ok: true, result })
  }
  const made: any = await credentials.create({ publicKey: { challenge: CHALLENGE, rp: { id: "example.com" }, user, pubKeyCredParams: [{ type: "public-key", alg: -7 }] } })
  const used: any = await credentials.get({ publicKey: { challenge: CHALLENGE } })
  port.close()
  expect(native).toEqual([])
  // A browser's credential keeps its methods on the prototype, so pages
  // (GitHub's passkey sign-up among them) replace them, in strict mode.
  const page = () => "the page's"
  for (const cred of [made, used]) {
    cred.toJSON = page
    cred.getClientExtensionResults = page
    expect([cred.toJSON(), cred.getClientExtensionResults()]).toEqual([page(), page()])
  }
  made.response.getTransports = page
  expect(made.response.getTransports()).toBe(page())
  // Its fields are getter-only accessors on a browser's: assigning to them throws in strict mode, and nothing changes.
  for (const [target, key] of [[made, "id"], [made, "rawId"], [made, "type"], [made, "response"], [used, "authenticatorAttachment"], [made.response, "clientDataJSON"], [made.response, "attestationObject"], [used.response, "signature"]] as const) {
    const before = target[key]
    expect(() => {
      target[key] = "the page's"
    }).toThrow(TypeError)
    expect(target[key]).toBe(before)
  }
})

test("a sign-in naming a legacy U2F appid gets a Deadbolt passkey reporting appid false, a fresh copy each read", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  answering(port)
  const answer = port.onmessage!
  const asked: any[] = []
  port.onmessage = (e) => {
    if (e.data.op !== "ack") asked.push(e.data)
    answer.call(port, e)
  }
  const used: any = await credentials.get({ publicKey: { challenge: CHALLENGE, extensions: { appid: "https://www.gstatic.com/securitykey/origins.json", uvm: true } } })
  port.close()
  expect(native).toEqual([])
  expect(asked[0].payload.hasUnsupportedExtensions).toBe(false)
  expect(used.getClientExtensionResults()).toEqual({ appid: false })
  expect(used.toJSON().clientExtensionResults).toEqual({ appid: false })
  const read = used.getClientExtensionResults()
  read.appid = true
  read.prf = { enabled: true }
  used.toJSON().clientExtensionResults.appid = "the page's"
  expect(used.getClientExtensionResults()).toEqual({ appid: false })
  expect(used.toJSON().clientExtensionResults).toEqual({ appid: false })
})

test("Google's sign-in, with its own extensions beside appid, is Deadbolt's, never the browser's QR sheet", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  answering(port)
  const answer = port.onmessage!
  const asked: any[] = []
  port.onmessage = (e) => {
    if (e.data.op !== "ack") asked.push(e.data)
    answer.call(port, e)
  }
  // As accounts.google.com/v3/signin/challenge/pk/presend asks.
  const extensions = { appid: "https://www.gstatic.com/securitykey/origins.json", googleLegacyAppidSupport: true, cableAuthentication: [{ version: 1 }] }
  const used: any = await credentials.get({ publicKey: { challenge: CHALLENGE, rpId: "google.com", extensions } })
  port.close()
  expect(native).toEqual([])
  expect(asked[0].payload.hasUnsupportedExtensions).toBe(false)
  expect(used.getClientExtensionResults()).toEqual({ appid: false })
})

test("a registration's optional and vendor extensions are left out of its outputs, not sent to the browser", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  answering(port)
  const extensions = {
    credProps: true,
    googleLegacyAppidSupport: true,
    cableRegistration: {},
    uvm: true,
    minPinLength: true,
    credentialProtectionPolicy: "userVerificationOptional",
    enforceCredentialProtectionPolicy: false,
  }
  const made: any = await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [{ type: "public-key", alg: -7 }], extensions } })
  port.close()
  expect(native).toEqual([])
  expect(made.getClientExtensionResults()).toEqual({ credProps: { rk: true } })
})

test("a registration's answerable extensions report their outputs, nested ones copied on every read", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  answering(port)
  const extensions = {
    credProps: true,
    appidExclude: "https://example.com",
    largeBlob: { support: "preferred" },
    credentialProtectionPolicy: "userVerificationOptional",
    enforceCredentialProtectionPolicy: false,
    uvm: true,
    minPinLength: true,
  }
  const made: any = await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [{ type: "public-key", alg: -7 }], extensions } })
  port.close()
  expect(native).toEqual([])
  const expected = { credProps: { rk: true }, appidExclude: false, largeBlob: { supported: false } }
  expect(made.getClientExtensionResults()).toEqual(expected)
  expect(made.toJSON().clientExtensionResults).toEqual(expected)
  const first = made.getClientExtensionResults()
  first.credProps.rk = false
  first.largeBlob.supported = true
  made.toJSON().clientExtensionResults.credProps.rk = "the page's"
  expect(made.getClientExtensionResults()).toEqual(expected)
  expect(made.toJSON().clientExtensionResults).toEqual(expected)
  expect(made.getClientExtensionResults().credProps).not.toBe(made.getClientExtensionResults().credProps)
})

test("a call asking for an extension output Deadbolt doesn't make goes to the browser", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  port.onmessage = (e) => {
    if (e.data.op !== "ack") port.postMessage({ id: e.data.id, ok: true, result: { fallback: e.data.payload.hasUnsupportedExtensions } })
  }
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [], extensions: { largeBlob: { support: "required" } } } })).toBe("native")
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, extensions: { prf: { eval: { first: new Uint8Array(32) } } } } })).toBe("native")
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [], extensions: { credentialProtectionPolicy: "userVerificationRequired", enforceCredentialProtectionPolicy: true } } })).toBe("native")
  // Beside a vendor's extension Deadbolt ignores, still the browser's.
  expect(await credentials.create({ publicKey: { challenge: CHALLENGE, user, pubKeyCredParams: [], extensions: { googleLegacyAppidSupport: true, hmacCreateSecret: true } } })).toBe("native")
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, extensions: { cableAuthentication: [{ version: 1 }], payment: { isPayment: true } } } })).toBe("native")
  expect(await credentials.get({ publicKey: { challenge: CHALLENGE, extensions: { getCredBlob: true } } })).toBe("native")
  port.close()
  expect(native.map((n) => n.kind)).toEqual(["create", "get", "create", "create", "get", "get"])
})

test("capability probes are the browser's until the channel is up on a secure page, then Deadbolt's", async () => {
  const { PublicKeyCredential: PKC, probes, offer } = await hooked()
  const browserCapabilities = { conditionalCreate: false, hybridTransport: true, userVerifyingPlatformAuthenticator: false }
  const ask = async () => [await PKC.isUserVerifyingPlatformAuthenticatorAvailable(), await PKC.isConditionalMediationAvailable(), await PKC.getClientCapabilities()]
  // Before the extension's port: the browser answers.
  expect(await ask()).toEqual([false, false, browserCapabilities])
  expect(probes.splice(0)).toEqual(["uvpa", "conditional", "capabilities"])
  const port = offer()
  // On plain http the browser still answers.
  expect(await insecure(ask)).toEqual([false, false, browserCapabilities])
  expect(probes.splice(0)).toEqual(["uvpa", "conditional", "capabilities"])
  // The channel up on a secure page: Deadbolt is the platform authenticator, over the browser's own capabilities.
  const [uvpa, conditional, capabilities] = await ask()
  expect([uvpa, conditional]).toEqual([true, true])
  expect(capabilities).toEqual({
    conditionalCreate: false,
    hybridTransport: true,
    userVerifyingPlatformAuthenticator: true,
    conditionalGet: true,
    passkeyPlatformAuthenticator: true,
    "extension:credProps": true,
  })
  expect(capabilities).not.toHaveProperty("extension:appid")
  expect(probes.splice(0)).toEqual(["capabilities"])
  port.close()
  // Still static methods, as the browser defined them: writable, configurable, named.
  for (const name of ["isUserVerifyingPlatformAuthenticatorAvailable", "isConditionalMediationAvailable", "getClientCapabilities"]) {
    const descriptor = Object.getOwnPropertyDescriptor(PKC, name)!
    expect([descriptor.writable, descriptor.configurable, descriptor.enumerable]).toEqual([true, true, false])
    expect(descriptor.value.name).toBe(name)
    expect(descriptor.value).not.toHaveProperty("prototype")
  }
})

test("a probe the browser doesn't have, or won't let be replaced, stays as it is", async () => {
  const fixed = async () => false
  class Bare {
    static async isConditionalMediationAvailable() {
      return false
    }
  }
  Object.defineProperty(Bare, "isUserVerifyingPlatformAuthenticatorAvailable", { value: fixed, writable: false, configurable: false })
  const { offer } = await hooked(Bare)
  const port = offer()
  expect(Object.getOwnPropertyNames(Bare)).not.toContain("getClientCapabilities")
  expect((Bare as any).isUserVerifyingPlatformAuthenticatorAvailable).toBe(fixed)
  expect(await (Bare as any).isConditionalMediationAvailable()).toBe(true)
  port.close()
})

test("the page's extensions are read once per call, so a getter can't tell the extension one thing and the credential another", async () => {
  const { credentials, native, offer } = await hooked()
  const port = offer()
  answering(port)
  const answer = port.onmessage!
  const asked: any[] = []
  port.onmessage = (e) => {
    if (e.data.op !== "ack") asked.push(e.data)
    answer.call(port, e)
  }
  const reads = { extensions: 0, enforce: 0 }
  // Supported on the first read; after it, enforced credProtect and a prf ask, or a throw.
  const extensions = Object.defineProperty({ credProps: true }, "enforceCredentialProtectionPolicy", {
    enumerable: true,
    get() {
      if (++reads.enforce > 1) throw new Error("read twice")
      return false
    },
  })
  const publicKey = Object.defineProperty({ challenge: CHALLENGE, user, pubKeyCredParams: [{ type: "public-key", alg: -7 }] }, "extensions", {
    get() {
      return ++reads.extensions > 1 ? { prf: {}, enforceCredentialProtectionPolicy: true } : extensions
    },
  })
  const made: any = await credentials.create({ publicKey })
  port.close()
  expect(native).toEqual([])
  expect(reads).toEqual({ extensions: 1, enforce: 1 })
  expect(asked[0].payload.hasUnsupportedExtensions).toBe(false)
  expect(made.getClientExtensionResults()).toEqual({ credProps: { rk: true } })
  expect(reads).toEqual({ extensions: 1, enforce: 1 })
})

test("a browser's getClientCapabilities that fails still gets Deadbolt's, while the channel is up", async () => {
  class Failing {
    static async getClientCapabilities() {
      throw new DOMException("no", "NotSupportedError")
    }
  }
  const { offer } = await hooked(Failing)
  expect(await (Failing as any).getClientCapabilities().catch((e: Error) => e.name)).toBe("NotSupportedError")
  const port = offer()
  expect(await (Failing as any).getClientCapabilities()).toEqual({
    conditionalGet: true,
    userVerifyingPlatformAuthenticator: true,
    passkeyPlatformAuthenticator: true,
    "extension:credProps": true,
  })
  port.close()
})

test("a second copy of the hook over the same PublicKeyCredential wraps nothing again, and an unmarkable one is left alone", async () => {
  const calls: string[] = []
  class Shared {
    static async isUserVerifyingPlatformAuthenticatorAvailable() {
      calls.push("uvpa")
      return false
    }
  }
  await hooked(Shared)
  const wrapped = (Shared as any).isUserVerifyingPlatformAuthenticatorAvailable
  await hooked(Shared)
  expect((Shared as any).isUserVerifyingPlatformAuthenticatorAvailable).toBe(wrapped)
  // Neither copy has a port yet: one call reaches the browser's once.
  expect(await (Shared as any).isUserVerifyingPlatformAuthenticatorAvailable()).toBe(false)
  expect(calls).toEqual(["uvpa"])
  const browsers = async () => false
  class Sealed {
    static isUserVerifyingPlatformAuthenticatorAvailable = browsers
  }
  Object.preventExtensions(Sealed)
  const { offer } = await hooked(Sealed)
  const port = offer()
  expect(Sealed.isUserVerifyingPlatformAuthenticatorAvailable).toBe(browsers)
  port.close()
})
