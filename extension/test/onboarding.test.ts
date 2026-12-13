// First run on the vault page (vault/onboarding.ts), as the desktop app's:
// Welcome, Create (passphrase twice, the kit once) and Join (the code, then
// this device's passphrase).

import { beforeEach, expect, jest, test } from "bun:test"
import type { WaitTurn } from "../src/bg/vault-messages"
import { FOUND_MS, Onboarding } from "../src/vault/onboarding"
import type { DeviceStatus } from "../src/vault/request"
import { installChrome, type FakeChrome } from "./chrome"

let fake: FakeChrome
let root: HTMLElement
let asked: Array<Record<string, unknown>>
let messages: Array<{ request: Record<string, unknown>; wait?: WaitTurn }>
let answers: Record<string, (request: Record<string, unknown>, wait?: WaitTurn) => unknown>
let finished = 0

const settle = () => new Promise((r) => setTimeout(r, 0))
const button = (name: string) => [...root.querySelectorAll("button")].find((b) => b.textContent?.trim() === name) as HTMLButtonElement

beforeEach(() => {
  fake = installChrome()
  document.body.replaceChildren((root = document.createElement("main")))
  asked = []
  messages = []
  finished = 0
  answers = {
    strength: (r) => ({ ok: { strength: String(r.passphrase).length < 8 ? "too-short" : "strong" } }),
  }
  fake.runtimeAnswer = (message) => {
    const { request, wait } = message as { request: Record<string, unknown>; wait?: WaitTurn }
    asked.push(request)
    messages.push({ request, wait })
    return answers[String(request.type)]?.(request, wait) ?? { ok: null }
  }
})

function start(status: DeviceStatus) {
  new Onboarding(root, () => void finished++, status).render()
}

async function type(input: HTMLInputElement, text: string) {
  input.value = text
  input.dispatchEvent(new Event("input"))
  await settle()
  await settle()
}

test("Welcome offers Create a vault and Join from another device", () => {
  start({ state: "not-set-up" })
  expect(button("Create a vault")).toBeTruthy()
  expect(button("Join from another device")).toBeTruthy()
})

test("Create takes a passphrase twice, refuses a short one, then shows the kit once", async () => {
  answers.create = () => ({ ok: { vault: "personal", kit: Array.from({ length: 24 }, (_, i) => `w${i}`).join(" ") } })
  start({ state: "not-set-up" })
  button("Create a vault").click()
  // The browser names the device itself: nothing asks for a name.
  expect(root.querySelectorAll("input")).toHaveLength(2)
  const [first, second] = root.querySelectorAll<HTMLInputElement>("input[type=password]")
  await type(first, "short")
  await type(second, "short")
  expect(button("Create vault").disabled).toBe(true)
  await type(first, "correct horse battery")
  await type(second, "correct horse battery")
  expect(button("Create vault").disabled).toBe(false)
  button("Create vault").click()
  await settle()
  await settle()
  expect(asked.find((a) => a.type === "create")).toMatchObject({ passphrase: "correct horse battery" })
  expect(root.textContent).toContain("Vault created")
  await new Promise((r) => setTimeout(r, 1000))
  expect(root.textContent).toContain("Your way back if every device is lost. Shown once.")
  expect(root.querySelectorAll(".kit > span")).toHaveLength(24)
  button("I’ve saved these words").click()
  expect(finished).toBe(1)
})

test("a whole code pasted into the empty field joins at once, and the passphrase comes after", async () => {
  answers["join-start"] = () => ({ ok: { vault: "personal", inviter: "MacBook" } })
  start({ state: "not-set-up" })
  button("Join from another device").click()
  const code = root.querySelector<HTMLInputElement>("input")!
  const paste = new Event("paste", { cancelable: true }) as Event & { clipboardData: { getData(): string } }
  paste.clipboardData = { getData: () => "Violin-Garden-Tiger-Lamp" }
  code.dispatchEvent(paste)
  await settle()
  await settle()
  expect(asked.find((a) => a.type === "join-start")).toMatchObject({ code: "violin-garden-tiger-lamp" })
  // The same passphrase step as Create, with Cancel in the corner and Open vault.
  expect(root.textContent).toContain("Create a passphrase")
  expect(root.textContent).toContain("It unlocks Shuvbolt on this device. There’s no reset.")
  expect(button("Cancel")).toBeTruthy()
  expect(button("Open vault")).toBeTruthy()
})

test("a join that is still receiving the vault is asked again until it answers", async () => {
  let turns = 0
  answers["join-start"] = () => (++turns < 4 ? { pending: true } : { ok: { vault: "personal", inviter: "MacBook" } })
  start({ state: "not-set-up" })
  button("Join from another device").click()
  await type(root.querySelector<HTMLInputElement>("input")!, "violin garden tiger lamp")
  button("Join").click()
  for (let i = 0; i < 6; i++) await settle()
  const joinMessages = messages.filter((m) => m.request.type === "join-start")
  expect(joinMessages).toHaveLength(4)
  expect(new Set(joinMessages.map((m) => JSON.stringify(m.request))).size).toBe(1)
  expect("wait" in joinMessages[0].request).toBe(false)
  const id = joinMessages[0].wait!.id
  expect(typeof id).toBe("string")
  expect(id.length).toBeGreaterThan(0)
  expect(joinMessages.map((m) => m.wait)).toEqual([
    { id, resume: false },
    { id, resume: true },
    { id, resume: true },
    { id, resume: true },
  ])
  expect(root.textContent).toContain("Create a passphrase")
})

test("a join continuation that gets wait-lost recovers via status without restarting join-start", async () => {
  let turns = 0
  answers["join-start"] = () => (++turns === 1 ? { pending: true } : { error: { code: "wait-lost", message: "The pairing wait was interrupted. Try again." } })
  answers.status = () => ({ ok: { state: "not-set-up", joined: { vault: "personal", inviter: "MacBook" } } })
  start({ state: "not-set-up" })
  button("Join from another device").click()
  await type(root.querySelector<HTMLInputElement>("input")!, "violin garden tiger lamp")
  button("Join").click()
  for (let i = 0; i < 6; i++) await settle()
  const joinMessages = messages.filter((m) => m.request.type === "join-start")
  expect(joinMessages).toHaveLength(2)
  expect(joinMessages.map((m) => m.wait?.resume)).toEqual([false, true])
  expect(messages.find((m) => m.request.type === "status")?.wait).toBeUndefined()
  expect(root.textContent).toContain("Create a passphrase")
})

test("a late success or error from a cancelled join never clobbers or cancels a second attempt", async () => {
  for (const outcome of ["success", "error"] as const) {
    asked = []
    messages = []
    const joins: Array<(reply: unknown) => void> = []
    answers["join-start"] = () => new Promise((r) => joins.push(r))
    start({ state: "not-set-up" })
    button("Join from another device").click()
    await type(root.querySelector<HTMLInputElement>("input")!, "violin garden tiger lamp")
    button("Join").click()
    await settle()
    expect(joins).toHaveLength(1)

    // Cancel attempt 1, then immediately start attempt 2.
    button("Cancel").click()
    await settle()
    await settle()
    expect(asked.filter((a) => a.type === "join-cancel")).toHaveLength(1)
    await type(root.querySelector<HTMLInputElement>("input")!, "amber river castle pine")
    button("Join").click()
    await settle()
    expect(joins).toHaveLength(2)

    // Attempt 1 settles late while attempt 2 is running.
    joins[0](
      outcome === "success"
        ? { ok: { vault: "stale", inviter: "OldMac" } }
        : { error: { code: null, message: "No device is showing that code." } },
    )
    await settle()
    await settle()
    expect(root.textContent).toContain("Joining")
    expect(root.textContent).not.toContain("Create a passphrase")
    expect(root.textContent).not.toContain("No device is showing that code.")
    // No spurious join-cancel for attempt 2.
    expect(asked.filter((a) => a.type === "join-cancel")).toHaveLength(1)

    // Attempt 2 completes normally.
    joins[1]({ ok: { vault: "personal", inviter: "Studio" } })
    await settle()
    await settle()
    expect(root.textContent).toContain("Create a passphrase")
  }
})

test("a long join says it found the device and is receiving the vault, and can still be cancelled", async () => {
  answers["join-start"] = () => new Promise(() => {})
  start({ state: "not-set-up" })
  button("Join from another device").click()
  await type(root.querySelector<HTMLInputElement>("input")!, "violin garden tiger lamp")
  jest.useFakeTimers()
  try {
    button("Join").click()
    jest.advanceTimersByTime(FOUND_MS - 1)
    expect(root.textContent).toContain("Joining")
    expect(root.textContent).not.toContain("Receiving the vault")
    jest.advanceTimersByTime(1)
    expect(root.textContent).toContain("Found the other device")
    expect(root.textContent).toContain("Receiving the vault")
    expect(root.textContent).toContain("A large vault can take a few minutes. Keep this page open.")
    // Hours on, nothing here has given up.
    jest.advanceTimersByTime(3 * 60 * 60_000)
    expect(root.textContent).toContain("Receiving the vault")
  } finally {
    jest.useRealTimers()
  }
  button("Cancel").click()
  await settle()
  await settle()
  expect(asked.some((a) => a.type === "join-cancel")).toBe(true)
  expect(root.textContent).toContain("Join cancelled. Nothing was saved.")
})

test("a wrong code keeps its words and says why in one line", async () => {
  answers["join-start"] = () => ({ error: { code: null, message: "No device is showing that code." } })
  start({ state: "not-set-up" })
  button("Join from another device").click()
  const code = root.querySelector<HTMLInputElement>("input")!
  await type(code, "violin garden tiger lamp")
  button("Join").click()
  await settle()
  await settle()
  expect(root.textContent).toContain("No device is showing that code.")
  expect(root.querySelector<HTMLInputElement>("input")!.value).toBe("violin garden tiger lamp")
})

test("cancelling a join before the passphrase saves nothing, and goes back to the code", async () => {
  start({ state: "not-set-up", joined: { vault: "personal", inviter: "MacBook" } })
  button("Cancel").click()
  await settle()
  await settle()
  expect(asked.some((a) => a.type === "join-cancel")).toBe(true)
  expect(root.textContent).toContain("Join cancelled. Nothing was saved.")
  expect(root.textContent).toContain("Join from another device")
})

test("anything else a join can't do is said after Couldn’t join., as a sentence", async () => {
  answers["join-start"] = () => ({ error: { code: null, message: "the other device refused: removed" } })
  start({ state: "not-set-up" })
  button("Join from another device").click()
  await type(root.querySelector<HTMLInputElement>("input")!, "violin garden tiger lamp")
  button("Join").click()
  await settle()
  await settle()
  expect(root.textContent).toContain("Couldn’t join. The other device refused: removed.")
})

test("Join's code comes from the desktop's App, Mobile and CLI tabs", () => {
  start({ state: "not-set-up" })
  button("Join from another device").click()
  expect([...root.querySelectorAll("[role=tab]")].map((t) => t.textContent)).toEqual(["App", "Mobile", "CLI"])
  expect(root.textContent).toContain("Open Shuvbolt on a device with your vault")
  expect(root.querySelector("input")!.getAttribute("placeholder")).toBe("violin garden tiger lamp")
  button("CLI").click()
  expect(root.textContent).toContain("Open a terminal on a machine with your vault")
  expect(root.textContent).toContain("shuvbolt devices add")
})
