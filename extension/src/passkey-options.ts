// The page's navigator.credentials options, serialized for the extension in
// the page's own world by passkey-hook.ts. Ported from Foyer
// (github.com/R44VC0RP/foyer, src/passkey-hook.ts, by Ryan Vogel).
//
// Options go whole: the extension, not this side, decides what it can
// answer, and anything it can't goes to the browser.

function bytes(source: unknown): Uint8Array | undefined {
  if (source instanceof ArrayBuffer) return new Uint8Array(source)
  if (ArrayBuffer.isView(source)) return new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
  return undefined
}

function b64url(source: unknown): string | undefined {
  const b = bytes(source)
  if (!b) return undefined
  let s = ""
  for (const x of b) s += String.fromCharCode(x)
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

// A list the page passes may be any iterable, a generator say, that reads
// only once. So the hook reads each list the extension looks at into an
// array, once, before anything else, and both the extension and the
// browser's own flow get that array; the browser never sees a spent iterator.
// Anything not iterable stays as it is, for the browser to refuse.
function materialize(list: unknown): unknown {
  if ((typeof list !== "object" && typeof list !== "function") || list === null) return list
  const iterator = (list as any)[Symbol.iterator]
  if (typeof iterator !== "function") return list
  return Array.from({ [Symbol.iterator]: () => iterator.call(list) })
}

const LISTS = { get: ["allowCredentials"], create: ["excludeCredentials", "pubKeyCredParams"] } as const

const own = (target: object, key: string, value: unknown) => Object.defineProperty(target, key, { value, enumerable: true, configurable: true, writable: true })

/**
 * The page's options with its lists read once into arrays. Everything else
 * is the page's own, inherited, so the browser reads every member it knows,
 * as from the page's object.
 */
export function snapshot(kind: "get" | "create", options: object, publicKey: object): object {
  const pk = Object.create(publicKey)
  for (const key of LISTS[kind]) own(pk, key, materialize((publicKey as any)[key]))
  return own(Object.create(options), "publicKey", pk)
}

// Every entry, so the extension sees the whole list: one that isn't a
// public-key credential id goes as null, and the call to the browser.
const ids = (list: unknown) => {
  if (list === undefined) return undefined
  if (typeof list !== "object" || list === null || typeof (list as any)[Symbol.iterator] !== "function") return null
  return Array.from(list as Iterable<any>, (c) => (c?.type === "public-key" && b64url(c.id)) || null)
}
// Likewise each algorithm, null where the entry isn't a public-key one with
// a numeric alg.
const algorithms = (list: unknown) => {
  if (list === undefined) return undefined
  if (!Array.isArray(list)) return null
  return list.map((p) => (p?.type === "public-key" && typeof p.alg === "number" ? p.alg : null))
}
const text = (v: unknown) => (typeof v === "string" ? v : undefined)
const num = (v: unknown) => (typeof v === "number" ? v : undefined)

export type Extensions = { unsupported: boolean; results: Record<string, unknown> }

const unsupported = (): Extensions => ({ unsupported: true, results: {} })

/**
 * `largeBlob: { support: "preferred" }` and nothing else defined: a site
 * that takes a passkey without it. Each own key is read once; `read` and
 * `write` are read through the prototype too, as the browser reads them.
 */
function largeBlobPreferred(value: unknown): boolean {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false
  const entries = Object.entries(value)
  const own = new Set(entries.map(([key]) => key))
  if (["read", "write"].some((key) => !own.has(key) && (value as any)[key] !== undefined)) return false
  const defined = entries.filter(([, v]) => v !== undefined)
  return defined.length === 1 && defined[0][0] === "support" && defined[0][1] === "preferred"
}

/**
 * One input on a `get`: the client extension output it makes, `undefined`
 * for none, or `false` where Deadbolt can't honor it. `appid` is the legacy
 * U2F fallback (WebAuthn L2 §10.1): a Deadbolt passkey is always found by
 * the rpId, so it reports `false`, and a site with only a U2F key has no
 * Deadbolt passkey, which already goes to the browser.
 */
function getInput(key: string, value: unknown): [string, unknown] | undefined | false {
  if (key === "appid") return typeof value === "string" && ["appid", false]
  if (key === "uvm") return typeof value === "boolean" && undefined
  if (key === "credProps") return undefined
  if (key === "enforceCredentialProtectionPolicy") return value === false && undefined
  return false
}

/**
 * One input on a `create`, as `getInput`. Every Deadbolt passkey is
 * discoverable (`credProps.rk`). `appidExclude` (WebAuthn L2 §10.2)
 * names U2F keys Deadbolt never holds, so `false`; `uvm` and `minPinLength`
 * are hints an authenticator may ignore; credProtect is honored whenever
 * it isn't enforced, a Deadbolt passkey never leaving the vault.
 */
function createInput(key: string, value: unknown): [string, unknown] | undefined | false {
  if (key === "credProps") return value ? ["credProps", { rk: true }] : undefined
  if (key === "appidExclude") return typeof value === "string" && ["appidExclude", false]
  if (key === "uvm" || key === "minPinLength") return typeof value === "boolean" && undefined
  if (key === "credentialProtectionPolicy") return typeof value === "string" && undefined
  if (key === "enforceCredentialProtectionPolicy") return value === false && undefined
  if (key === "largeBlob") return largeBlobPreferred(value) && ["largeBlob", { supported: false }]
  return false
}

/**
 * The page's client extension inputs, read once: whether it asked for an
 * output Deadbolt doesn't make (`prf`, `largeBlob` required, credProtect's
 * enforcement, a key it doesn't know, ...), and otherwise the outputs its
 * credential reports. A credential without what was asked is broken for the
 * page, so an unsupported call goes to the browser's own authenticator.
 *
 * Only an own enumerable key counts, one whose value isn't `undefined`, and
 * a getter that throws reads as asked for: the page wanted something this
 * can't read. `extensions` that isn't an object is the browser's TypeError.
 * credProtect's own default is no ask at all, and Chrome's
 * `parseCreationOptionsFromJSON` puts it on the object whether the page
 * named it or not.
 *
 * Every member is read once, so a page's getter can't answer this side one
 * way and the credential another: the hook reads them once per call and
 * passes the result to `serializeGet`/`serializeCreate`.
 */
export function clientExtensions(kind: "get" | "create", publicKey: any): Extensions {
  try {
    const extensions: unknown = publicKey?.extensions
    if (extensions === undefined || extensions === null) return { unsupported: false, results: {} }
    if (typeof extensions !== "object") return unsupported()
    const input = kind === "get" ? getInput : createInput
    const results: Record<string, unknown> = {}
    let enforceSeen = false
    for (const [key, value] of Object.entries(extensions)) {
      if (key === "enforceCredentialProtectionPolicy") enforceSeen = true
      if (value === undefined) continue
      const output = input(key, value)
      if (output === false) return unsupported()
      if (output) results[output[0]] = output[1]
    }
    // Enforcement the browser would read through the prototype is enforcement still.
    if (kind === "create" && !enforceSeen) {
      const enforce = (extensions as any).enforceCredentialProtectionPolicy
      if (enforce !== undefined && enforce !== false) return unsupported()
    }
    return { unsupported: false, results }
  } catch {
    return unsupported()
  }
}

export function serializeGet(options: any, extensions?: Extensions) {
  const pk = options.publicKey
  return {
    challenge: b64url(pk.challenge),
    rpId: text(pk.rpId),
    allow: ids(pk.allowCredentials),
    userVerification: text(pk.userVerification),
    mediation: text(options.mediation),
    timeout: num(pk.timeout),
    hasUnsupportedExtensions: (extensions ?? clientExtensions("get", pk)).unsupported,
  }
}

export function serializeCreate(options: any, extensions?: Extensions) {
  const pk = options.publicKey
  const select = pk.authenticatorSelection ?? {}
  return {
    challenge: b64url(pk.challenge),
    rpId: text(pk.rp?.id),
    user: { id: b64url(pk.user?.id), name: String(pk.user?.name ?? ""), displayName: String(pk.user?.displayName ?? "") },
    algorithms: algorithms(pk.pubKeyCredParams),
    exclude: ids(pk.excludeCredentials),
    userVerification: text(select.userVerification),
    attachment: text(select.authenticatorAttachment),
    timeout: num(pk.timeout),
    hasUnsupportedExtensions: (extensions ?? clientExtensions("create", pk)).unsupported,
  }
}
