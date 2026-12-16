// Settings: when the vault locks by itself, the passphrase, Lock and Sync
// now, and erasing this device.

import { confirmAction } from "../ui/destructive"
import { cleanAutoLock, IDLE_CHOICES } from "../bg/auto-lock"
import { JOIN_TIMING_KEY, UNLOCK_TIMING_KEY, type JoinTiming, type UnlockTiming } from "../bg/vault-messages"
import { h } from "../ui/dom"
import { ask, autoLock, passkeyGrace } from "./request"
import { button, field, heading, note, passphrasePair, secretInput } from "./ui"

const idleWords = (minutes: number) => (minutes === 0 ? "Only when the browser quits" : minutes < 60 ? `After ${minutes} min unused` : `After ${minutes / 60} h unused`)
const graceChoices = [[0, "Off"], [60, "1 min"], [300, "5 min"], [900, "15 min"], [3600, "1 h"]] as const
const ms = (value: number | undefined) => `${Math.round(value ?? 0)} ms`
const size = (bytes: number) => bytes < 1024 * 1024 ? `${Math.round(bytes / 1024)} KB` : `${(bytes / (1024 * 1024)).toFixed(1)} MB`
const TIMING_FIELDS = ["coldStart", "startupMs", "wasmMs", "idbMs", "storeBytes", "walBytes", "packBytes", "chunks", "workerMs", "kdfMs", "localMs", "engineMs", "durableMs", "publishMs", "totalMs", "firstPopupMs", "requestWaitMs", "workerStallMs", "durableWaitMs", "syncPeersTried", "syncPeersReached", "syncFramesIn", "syncFramesOut", "syncBytesIn", "syncBytesOut"] as const

function validTiming(value: unknown): value is UnlockTiming & { totalMs: number } {
  if (!value || typeof value !== "object") return false
  return TIMING_FIELDS.every((field) => typeof (value as Record<string, unknown>)[field] === "number" && Number.isFinite((value as Record<string, number>)[field]) && (value as Record<string, number>)[field] >= 0)
}

function validJoin(value: unknown): value is JoinTiming {
  if (!value || typeof value !== "object") return false
  const join = value as Record<string, number>
  return ["totalMs", "bytesReceived", "waitTurns", "longestGapMs"].every((field) => typeof join[field] === "number" && Number.isFinite(join[field]) && join[field] >= 0) && Number.isInteger(join.waitTurns)
}

function unlockDiagnostic(timing: UnlockTiming & { totalMs: number }): HTMLElement {
  return h("div", { class: "panel unlock-timing" },
    heading("Last unlock", `${ms(timing.totalMs)} total · ${size(timing.storeBytes)} store · ${timing.chunks} chunks`),
    h("p", { class: "muted" }, `Worker ${ms(timing.workerMs)}`),
    h("p", { class: "muted" }, `Argon2 ${ms(timing.kdfMs)} · local ${ms(timing.localMs)} · engine ${ms(timing.engineMs)} · durable ${ms(timing.durableMs)} · publish ${ms(timing.publishMs)}`),
    h("p", { class: "muted" }, `Worker started ${timing.coldStart ? "during this unlock" : "earlier"} · ${ms(timing.startupMs)} · Wasm ${ms(timing.wasmMs)} · IndexedDB ${ms(timing.idbMs)}`),
    h("p", { class: "muted" }, `WAL ${size(timing.walBytes)} · pack ${size(timing.packBytes)}`),
    h("p", { class: "muted" }, `First popup ${ms(timing.firstPopupMs)} · longest request ${ms(timing.requestWaitMs)} · worker stall ${ms(timing.workerStallMs)} · durable wait ${ms(timing.durableWaitMs)}`),
    h("p", { class: "muted" }, `Sync ${timing.syncPeersReached}/${timing.syncPeersTried} peers · in ${timing.syncFramesIn} frames / ${size(timing.syncBytesIn)} · out ${timing.syncFramesOut} frames / ${size(timing.syncBytesOut)}`),
  )
}

export class Settings {
  private said: { text: string; danger: boolean } | null = null

  constructor(private pane: HTMLElement) {}

  async render() {
    const [settingValue, stored] = await Promise.all([autoLock(), chrome.storage.session.get([UNLOCK_TIMING_KEY, JOIN_TIMING_KEY]).catch(() => ({}))])
    const value = (stored as Record<string, unknown>)[UNLOCK_TIMING_KEY]
    const timing = validTiming(value) ? value : undefined
    const joined = (stored as Record<string, unknown>)[JOIN_TIMING_KEY]
    const join = validJoin(joined) ? joined : undefined
    const setting = cleanAutoLock(settingValue)
    const idle = h("select", { class: "choose", "aria-label": "Lock" }, ...IDLE_CHOICES.map((m) => h("option", { value: String(m), ...(m === setting.idleMinutes ? { selected: "" } : {}) }, idleWords(m))))
    const withSystem = h("input", { type: "checkbox", ...(setting.withSystem ? { checked: "" } : {}) })
    const save = () => void autoLock({ idleMinutes: Number(idle.value), withSystem: withSystem.checked })
    idle.addEventListener("change", save)
    withSystem.addEventListener("change", save)

    const grace = h("select", { class: "choose", disabled: "", "aria-describedby": "passkey-grace-help" },
      h("option", { value: "", disabled: "" }, "Loading…"),
      ...graceChoices.map(([seconds, label]) => h("option", { value: String(seconds) }, label)),
    )
    const graceError = note("", true)
    graceError.hidden = true
    const showGraceError = (text: string) => {
      graceError.hidden = false
      graceError.textContent = text
    }
    const readGrace = async () => {
      try {
        grace.value = String(await passkeyGrace())
        grace.disabled = false
      } catch {
        grace.options[0]!.text = "Unavailable"
        grace.value = ""
        showGraceError("Couldn’t read passkey verification grace. Reopen Settings to try again.")
      }
    }
    grace.value = ""
    grace.addEventListener("change", async () => {
      grace.disabled = true
      graceError.hidden = true
      try {
        grace.value = String(await passkeyGrace(Number(grace.value)))
        grace.disabled = false
      } catch {
        showGraceError("Couldn’t save passkey verification grace.")
        await readGrace()
      }
    })

    const lock = button("Lock now")
    lock.addEventListener("click", () => void ask("lock"))
    const sync = button("Sync now")
    sync.addEventListener("click", () => {
      void ask("sync-now").then(
        () => this.say("Syncing with your other devices."),
        (err: Error) => this.say(err.message, true),
      )
    })

    this.pane.replaceChildren(
      h("h2", {}, "Settings"),
      ...(this.said ? [note(this.said.text, this.said.danger)] : []),
      heading("Lock", "This browser’s vault locks by itself, and always when the browser quits."),
      field("Lock", idle),
      h("label", { class: "toolbar" }, withSystem, h("span", {}, "Also when the computer locks")),
      h("div", { class: "row-actions" }, lock, sync),
      field("Passkey verification grace", grace),
      h("p", { id: "passkey-grace-help", class: "muted" }, "Off by default. When enabled, unlocking Shuvbolt or verifying a passkey starts a timer in this browser only. Each passkey still needs a click, which doesn’t extend the timer. Locking Shuvbolt or your screen, or changing this setting or your passphrase, resets it."),
      graceError,
      ...(timing ? [unlockDiagnostic(timing)] : []),
      ...(join ? [h("div", { class: "panel join-timing" }, heading("Last join", `${ms(join.totalMs)} total · ${size(join.bytesReceived)} received · ${join.waitTurns} wait turns`), h("p", { class: "muted" }, `Longest gap without bytes ${ms(join.longestGapMs)}`))] : []),
      this.changePassphrase(),
      this.erase(),
    )
    await readGrace()
  }

  private say(text: string, danger = false) {
    this.said = { text, danger }
    void this.render()
  }

  private changePassphrase(): HTMLElement {
    const current = secretInput("Current passphrase", "current-password")
    const change = button("Change passphrase")
    const pair = passphrasePair(
      () => change.toggleAttribute("disabled", pair.value() === null),
      () => go(),
    )
    change.setAttribute("disabled", "")
    const go = async () => {
      const passphrase = pair.value()
      if (passphrase === null) return pair.attempt()
      try {
        await ask("change-passphrase", { current: current.input.value, passphrase })
        this.say("The passphrase changed. Use the new one from now on.")
      } catch (err) {
        const code = (err as { code?: string }).code
        this.say(code === "wrong_passphrase" ? "The current passphrase isn’t right." : (err as Error).message, true)
      }
    }
    change.addEventListener("click", () => void go())
    return h("div", { class: "panel" }, heading("Passphrase", "It unlocks Shuvbolt in this browser only. Your other devices keep their own."), field("Current passphrase", current.box), pair.el, h("div", { class: "row-actions" }, change))
  }

  private erase(): HTMLElement {
    const passphrase = secretInput("Passphrase", "current-password")
    const erase = h("button", { class: "btn danger", type: "button" }, "Erase this device")
    confirmAction(erase, "Erase this browser’s copy? Your other devices keep the vault. Remove this device from them too.", "Erase this device", async () => {
      try {
        await ask("forget", { passphrase: passphrase.input.value })
        location.reload()
      } catch (err) {
        const code = (err as { code?: string }).code
        this.say(code === "wrong_passphrase" ? "That’s not the passphrase." : (err as Error).message, true)
      }
    })
    return h("div", { class: "danger-zone" }, heading("Erase this device", "Deletes this browser’s copy of the vault. Type the passphrase to erase it."), field("Passphrase", passphrase.box), h("div", { class: "row-actions" }, erase))
  }
}
