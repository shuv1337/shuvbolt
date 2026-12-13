// The vault page's requests to the extension's own vault (crates/ext-core's
// `Page`), through the background (`db:vault`, bg/local.ts).

import type { AutoLock } from "../bg/auto-lock"
import { send } from "../ui/dom"

type PageReply<T> = { ok: T } | { error: { code: string | null; message: string } } | { pending: true }

/** Why the vault refused: its code (`wrong_passphrase`, `locked`, …) and words. */
export class VaultError extends Error {
  constructor(
    readonly code: string | null,
    message: string,
  ) {
    super(message)
  }
}

const WAITS = new Set(["join-start", "device-add-wait"])

export async function ask<T = null>(type: string, fields: Record<string, unknown> = {}): Promise<T> {
  const waitId = WAITS.has(type) ? crypto.randomUUID() : undefined
  let reply = await send<PageReply<T>>({ type: "db:vault", request: { type, ...fields }, ...(waitId ? { wait: { id: waitId, resume: false } } : {}) })
  // A pairing wait still running (bg/local.ts `WAITS`): continuation turns rejoin it by id.
  while (reply && "pending" in reply) {
    reply = await send<PageReply<T>>({ type: "db:vault", request: { type, ...fields }, ...(waitId ? { wait: { id: waitId, resume: true } } : {}) })
  }
  if (!reply) throw new VaultError(null, "Shuvbolt didn’t answer. Reload the page and try again.")
  if ("error" in reply) throw new VaultError(reply.error.code, reply.error.message)
  return reply.ok
}

export type Strength = "too-short" | "weak" | "fair" | "strong"

export interface DeviceStatus {
  state: "ready" | "locked" | "not-set-up" | "unavailable"
  /** A join's vault, waiting for this device's passphrase. */
  joined?: { vault: string; inviter: string }
  device?: string
  vault?: string
}

export interface Field {
  name: string
  kind: string
  value: string
}

export interface Item {
  id: string
  short: string
  kind: string
  label: string
  detail: string | null
  fields: Field[]
  favorite: boolean
  tags: string[]
}

export interface AccountList {
  vault: string
  items: Item[]
  counts: Record<string, number>
}

export interface ItemPage {
  vault: string
  item: Item
  passkeys: { item: Item; rp_id: string; created: string | null; credential_short: string }[]
}

export interface Device {
  id: string
  name: string | null
  this: boolean
  online: boolean
  lastSeen: number | null
}

export interface KindSchema {
  kind: string
  singular: string
  plural: string
  primary: string | null
  fields: Array<{ name: string; kind: string; required: boolean; multiline: boolean }>
}

export const status = () => ask<DeviceStatus>("status")
export const strength = async (passphrase: string) => (await ask<{ strength: Strength }>("strength", { passphrase })).strength

export async function autoLock(set?: AutoLock): Promise<AutoLock | null> {
  return send<AutoLock>({ type: "db:auto-lock", ...(set ? { set } : {}) })
}

export async function passkeyGrace(seconds?: number): Promise<number> {
  const reply = seconds === undefined
    ? await ask<{ seconds: number }>("passkey-grace")
    : await ask<{ seconds: number }>("set-passkey-grace", { seconds })
  return reply.seconds
}

/** What this browser calls itself to the vault's other devices: "Chrome on macOS". */
export function deviceName(): string {
  const data = (navigator as Navigator & { userAgentData?: { brands?: Array<{ brand: string }>; platform?: string } }).userAgentData
  const brand = data?.brands?.map((b) => b.brand).find((b) => !/not.?a.?brand|chromium/i.test(b)) ?? "Chrome"
  const platform = data?.platform || (/Mac/.test(navigator.userAgent) ? "macOS" : /Win/.test(navigator.userAgent) ? "Windows" : /Linux/.test(navigator.userAgent) ? "Linux" : "")
  const name = brand.replace(/^Google /, "")
  return platform ? `${name} on ${platform}` : name
}
