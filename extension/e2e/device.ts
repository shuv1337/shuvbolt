// End-to-end run of the extension as it ships: its own Deadbolt device, no
// native host. Two browsers, each a fresh profile with the extension loaded:
// the first creates a vault and saves a login, shows a code (Devices › Add
// device), the second joins with it and chooses its passphrase, the login
// arrives there and fills a page from the in-page menu, and logins replicate
// both ways over n0's relays. Needs the network (the relays
// and the pairing rendezvous) and Playwright's Chromium.
//
//   bun e2e/device.ts [--dist <dir>] [--idle-reset]
//
// It builds its own copy first (scripts/build.ts --e2e-device): a fast
// passphrase KDF, otherwise the extension as it ships.

import { chromium, type BrowserContext, type Page } from "playwright-core"
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse, type AuthenticationResponseJSON, type RegistrationResponseJSON } from "@simplewebauthn/server"
import { mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

const ID = "jhocodkhpifjndffenppfmdkmiolngal"
const root = join(import.meta.dir, "..")
const distArg = process.argv.indexOf("--dist")
const dist = distArg > 0 ? process.argv[distArg + 1] : await mkdtemp(join(tmpdir(), "deadbolt-e2e-device-"))
if (distArg < 0) {
  const built = Bun.spawnSync(["bun", join(root, "scripts", "build.ts"), "--e2e-device", dist], { stdout: "inherit", stderr: "inherit" })
  if (!built.success) throw new Error("the e2e build failed")
}

// A sign-in page on a local dev host, which Deadbolt fills over plain http.
const server = Bun.serve({
  port: 0,
  fetch: () =>
    new Response(
      `<!doctype html><title>Sign in</title><form action="/done" method="post"><label>Email <input id="email" name="email" type="email" autocomplete="username"></label><label>Password <input id="password" name="password" type="password" autocomplete="current-password"></label><button>Sign in</button></form>`,
      { headers: { "content-type": "text/html" } },
    ),
})
const site = `http://localhost:${server.port}`

const dirs: string[] = []
const contexts: BrowserContext[] = []

async function browser(name: string): Promise<BrowserContext> {
  const dir = await mkdtemp(join(tmpdir(), `deadbolt-e2e-${name}-`))
  dirs.push(dir)
  const context = await chromium.launchPersistentContext(dir, {
    channel: "chromium",
    headless: true,
    viewport: { width: 1000, height: 720 },
    args: [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`],
  })
  contexts.push(context)
  context.setDefaultTimeout(30_000)
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"))
  if (!worker.url().startsWith(`chrome-extension://${ID}/`)) throw new Error(`extension id is ${worker.url()}`)
  return context
}

async function vault(context: BrowserContext): Promise<Page> {
  // A new install opens the vault page itself.
  const opened = context.pages().find((p) => p.url().includes("/vault.html"))
  if (opened) return opened
  const page = await context.newPage()
  await page.goto(`chrome-extension://${ID}/vault.html`)
  return page
}

function step(what: string) {
  console.log(`· ${what}`)
}

/** Waits until `probe` holds, polling. */
async function until(what: string, probe: () => Promise<boolean>, ms = 90_000) {
  const end = Date.now() + ms
  while (Date.now() < end) {
    if (await probe().catch(() => false)) return
    await new Promise((r) => setTimeout(r, 500))
  }
  throw new Error(`timed out: ${what}`)
}

/** A request for the vault, as the vault page makes it. */
function ask(page: Page, request: Record<string, unknown>) {
  return page.evaluate((request) => chrome.runtime.sendMessage({ type: "db:vault", request }), request) as Promise<{ ok?: unknown; error?: { code: string; message: string } }>
}

async function items(page: Page): Promise<string[]> {
  const reply = (await ask(page, { type: "items" })) as { ok?: { items: Array<{ label: string }> } }
  return reply.ok?.items.map((i) => i.label) ?? []
}

async function setPassphrase(page: Page, passphrase: string, submit: string) {
  await page.getByLabel("Passphrase", { exact: true }).fill(passphrase)
  await page.getByLabel("Repeat passphrase", { exact: true }).fill(passphrase)
  await page.getByRole("button", { name: submit }).click()
}

async function grace(page: Page, seconds: number) {
  await page.getByRole("button", { name: "Settings" }).click()
  await page.getByLabel("Passkey verification grace").selectOption(String(seconds))
  await until("the grace setting was saved", async () => JSON.stringify((await ask(page, { type: "passkey-grace" })).ok) === JSON.stringify({ seconds }), 5_000)
}

async function approvePasskey(page: Page, action: "Save" | "Sign in", passphrase?: string) {
  const menu = () => page.frames().find((f) => f.url().startsWith(`chrome-extension://${ID}/menu.html`))
  await until("the passkey prompt appeared", async () => (await menu()?.locator(".passkey-prompt").isVisible()) === true, 15_000)
  const prompt = menu()!.locator(".passkey-prompt")
  const field = prompt.locator("#passkey-passphrase")
  if ((await field.isVisible()) !== (passphrase !== undefined)) throw new Error(`unexpected passphrase prompt for ${action}`)
  if (passphrase !== undefined) await field.fill(passphrase)
  // The menu only accepts input after its frame has settled.
  const frame = await menu()!.frameElement()
  let previous = ""
  let moved = Date.now()
  await until("the passkey prompt settled", async () => {
    const box = JSON.stringify(await frame.boundingBox())
    if (box !== previous) {
      previous = box
      moved = Date.now()
    }
    return Date.now() - moved > 650
  }, 5_000)
  await prompt.getByRole("button", { name: action, exact: true }).click()
}

async function register(page: Page, userName: string, passphrase?: string) {
  await page.goto(`${site}/passkey`)
  const registration = await generateRegistrationOptions({
    rpID: "localhost", rpName: "Example", userName, supportedAlgorithmIDs: [-7],
    authenticatorSelection: { residentKey: "required", userVerification: passphrase ? "required" : "preferred" },
  })
  const created = page.evaluate(async (options) => {
    const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON({ ...options, extensions: undefined })
    return (await navigator.credentials.create({ publicKey }) as PublicKeyCredential).toJSON() as RegistrationResponseJSON
  }, registration)
  void created.catch(() => {})
  await approvePasskey(page, "Save", passphrase)
  const verified = await verifyRegistrationResponse({
    response: await created, expectedOrigin: site, expectedRPID: "localhost",
    expectedChallenge: registration.challenge, requireUserVerification: !!passphrase,
  })
  if (!verified.verified) throw new Error("passkey registration failed")
  return verified.registrationInfo.credential
}

async function passkeyGrace(a: Page, b: Page, first: Page, second: Page) {
  await grace(first, 300)
  const credential = await register(a, "grace@example.com", "correct horse battery staple")

  const sign = async (page: Page, passphrase?: string) => {
    await page.goto(`${site}/passkey`)
    const options = await generateAuthenticationOptions({
      rpID: "localhost", userVerification: "required", allowCredentials: [{ id: credential.id }],
    })
    const assertion = page.evaluate(async (options) => {
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON({ ...options, extensions: undefined })
      return (await navigator.credentials.get({ publicKey }) as PublicKeyCredential).toJSON() as AuthenticationResponseJSON
    }, options)
    void assertion.catch(() => {})
    await approvePasskey(page, "Sign in", passphrase)
    const checked = await verifyAuthenticationResponse({
      response: await assertion, credential, expectedOrigin: site, expectedRPID: "localhost",
      expectedChallenge: options.challenge, requireUserVerification: true,
    })
    if (!checked.verified) throw new Error("required-UV assertion failed")
  }
  await sign(a)
  await until("the passkey arrived on B", async () => (await items(second)).includes("localhost"))
  await sign(b, "another good passphrase")
  await grace(first, 0)
  await sign(a, "correct horse battery staple")
}

/** A second credential for localhost links to the existing Example login.
 * The site's allow list excludes the grace test credential. */
async function conditionalMenu(page: Page) {
  const credential = await register(page, "ada")
  for (const keyboard of [false, true]) for (const key of [false, true]) {
    await page.goto(`${site}/login`)
    const options = await generateAuthenticationOptions({
      rpID: "localhost", userVerification: "preferred", allowCredentials: [{ id: credential.id }],
    })
    const assertion = page.evaluate(async (options) => {
      document.querySelector("#email")!.setAttribute("autocomplete", "username webauthn")
      const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON({ ...options, extensions: undefined })
      return (await navigator.credentials.get({ publicKey, mediation: "conditional" }) as PublicKeyCredential).toJSON() as AuthenticationResponseJSON
    }, options)
    let answered = false
    void assertion.then(() => answered = true, () => answered = true)
    await page.waitForTimeout(500)
    await page.click("#email")
    const menu = () => page.frames().find((f) => f.url().startsWith(`chrome-extension://${ID}/menu.html`))
    await until("a single grouped login", async () => (await menu()?.locator("button.row").count()) === 1 && (await menu()?.getByText("1 passkey").isVisible()) === true, 15_000)
    const rows = menu()!.locator("button.row")
    await page.waitForTimeout(1200)
    if (keyboard) {
      await page.keyboard.press("ArrowDown")
      await page.keyboard.press("Enter")
    } else await rows.first().click()
    await rows.filter({ hasText: "Use password" }).waitFor()
    await page.waitForTimeout(1200)
    if (answered || await page.inputValue("#password")) throw new Error("opening the choices used a credential")
    if (keyboard) {
      if (key) await page.keyboard.press("ArrowDown")
      await page.keyboard.press("Enter")
    } else await rows.filter({ hasText: key ? "Passkey ·" : "Use password" }).click()
    if (key) {
      await until("conditional assertion", async () => answered, 15_000)
      const checked = await verifyAuthenticationResponse({
        response: await assertion, credential, expectedOrigin: site, expectedRPID: "localhost",
        expectedChallenge: options.challenge, requireUserVerification: false,
      })
      if (!checked.verified || await page.inputValue("#password")) throw new Error("expected only a passkey assertion")
    } else {
      await until("password fill", async () => (await page.inputValue("#password")) === "hunter22!x", 15_000)
      if (answered || await page.inputValue("#email") !== "ada") throw new Error("expected only a login fill")
    }
  }
  await page.close()
}

/** No native port, vault page or worker messages during the idle interval. */
async function idleReset(context: BrowserContext, first: Page) {
  const page = await context.newPage()
  await first.close()
  await page.route(`${site}/reset`, route => route.fulfill({ contentType: "text/html", body: `
    <style>input{display:block;width:350px;height:45px;margin:18px}</style>
    <main><h1>Reset your password</h1><form method="post" action="/login">
      <input id=new type=password autocomplete=new-password>
      <input id=confirm type=password autocomplete=new-password>
      <button>Reset password</button>
    </form></main>` }))
  const menu = async () => {
    const find = () => page.frames().find(f => f.url() === `chrome-extension://${ID}/menu.html`)
    await until("menu", async () => !!find(), 10_000)
    return find()!
  }
  await page.goto(`${site}/reset`)
  await page.click("#new")
  const generator = await menu()
  await generator.locator("#rows:not([aria-busy]) button.row").first().click()
  await until("generated pair", async () => {
    const value = await page.inputValue("#new")
    return !!value && value === await page.inputValue("#confirm")
  }, 8000)
  step("leave the vault closed past the 30s service worker idle timeout")
  await page.waitForTimeout(36_000)
  await page.evaluate(() => document.forms[0].submit())
  await page.waitForURL("**/login")
  const surface = await menu()
  await surface.locator(".offer-row .btn.primary").click()
  const opened = await vault(context)
  await until("login written to the vault", async () => (await items(opened)).length === 1, 12_000)
  console.log("ok: generated, idle, postback, save into local vault")
}

async function run() {
  const a = await browser("a")
  const first = await vault(a)

  step("A: create a vault")
  await first.getByRole("button", { name: "Create a vault" }).click()
  await first.getByLabel("Passphrase", { exact: true }).fill("short")
  if (await first.getByRole("button", { name: "Create vault" }).isEnabled()) throw new Error("a short passphrase is refused")
  await setPassphrase(first, "correct horse battery staple", "Create vault")
  await first.getByText("Recovery kit").waitFor()
  const kit = await first.locator(".kit > span").count()
  if (kit !== 24) throw new Error(`the kit has ${kit} words`)
  await first.getByRole("button", { name: "I’ve saved these words" }).click()
  await first.getByRole("heading", { name: "Items" }).waitFor()

  if (process.argv.includes("--idle-reset")) return idleReset(a, first)
  const b = await browser("b")
  step("A: save a login")
  const saved = await ask(first, { type: "item-new", kind: "login", name: "Example", fields: [{ name: "username", kind: null, value: "ada" }, { name: "password", kind: null, value: "hunter22!x" }, { name: "url", kind: null, value: site }] })
  if (saved.error) throw new Error(saved.error.message)

  step("A: Add device shows a code")
  await first.getByRole("button", { name: "Devices" }).click()
  await first.getByRole("button", { name: "Add device" }).click()
  const code = (await first.getByLabel("Code").textContent())?.trim() ?? ""
  if (code.split(" ").length !== 4) throw new Error(`the code is ${code}`)

  step("B: join with the code")
  const second = await vault(b)
  await second.getByRole("button", { name: "Join from another device" }).click()
  await second.getByRole("textbox", { name: "Code" }).fill(code)
  await second.getByRole("button", { name: "Join", exact: true }).click()
  await second.getByText("Create a passphrase").waitFor({ timeout: 120_000 })
  const before = (await ask(second, { type: "status" })) as { ok?: { state: string; joined?: unknown } }
  if (before.ok?.state !== "not-set-up" || !before.ok.joined) throw new Error("the vault waits in memory until the passphrase")
  await setPassphrase(second, "another good passphrase", "Open vault")
  await second.getByRole("heading", { name: "Items" }).waitFor()
  await first.getByText("was added").waitFor({ timeout: 60_000 })

  step("B: the login arrives")
  await until("A's login on B", async () => (await items(second)).includes("Example"))

  step("B: the login fills a page")
  const login = await b.newPage()
  await login.goto(`${site}/login`)
  await login.waitForTimeout(500)
  await login.click("#email")
  const menu = await (async () => {
    const end = Date.now() + 15_000
    while (Date.now() < end) {
      const frame = login.frames().find((f) => f.url().startsWith(`chrome-extension://${ID}/menu.html`))
      if (frame && (await frame.locator("button.row").count()) > 0) return frame
      await login.waitForTimeout(200)
    }
    throw new Error("no menu on the page")
  })()
  // The menu takes a pick once it has sat still and visible.
  await login.waitForTimeout(1200)
  await menu.locator("button.row", { hasText: "Example" }).first().click()
  await until("the page filled", async () => (await login.inputValue("#password")) === "hunter22!x", 15_000)
  if ((await login.inputValue("#email")) !== "ada") throw new Error("the username filled")
  await login.close()

  step("A: B's login arrives")
  await ask(second, { type: "item-new", kind: "login", name: "From B", fields: [{ name: "username", kind: null, value: "bob" }, { name: "password", kind: null, value: "pa55word!!" }] })
  await until("B's login on A", async () => (await items(first)).includes("From B"))

  step("Passkey verification grace: A reuses UV; B and A after disabling prompt again")
  await passkeyGrace(await a.newPage(), await b.newPage(), first, second)

  step("A: grouped password and passkey picks by pointer and keyboard")
  await conditionalMenu(await a.newPage())

  step("B: lock, then unlock")
  await ask(second, { type: "lock" })
  await second.getByText("Shuvbolt is locked").waitFor()
  await second.getByLabel("Passphrase", { exact: true }).fill("another good passphrase")
  await second.getByRole("button", { name: "Unlock" }).click()
  await second.getByRole("heading", { name: "Items" }).waitFor()
  if (!(await items(second)).includes("Example")) throw new Error("the vault is still there after unlocking")
  console.log("ok: create, add device, join, replicate, fill, passkey grace, lock and unlock")
}

try {
  await run()
} finally {
  server.stop(true)
  for (const c of contexts) await c.close().catch(() => {})
  for (const d of dirs) await rm(d, { recursive: true, force: true })
  if (distArg < 0) await rm(dist, { recursive: true, force: true })
}
