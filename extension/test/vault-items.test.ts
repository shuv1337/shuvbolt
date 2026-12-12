import { expect, test } from "bun:test"
import { Items } from "../src/vault/items"
import { installChrome } from "./chrome"

const settle = () => new Promise((resolve) => setTimeout(resolve, 0))

test("one login row opens each exact key; deletion uses only the displayed set", async () => {
  const pane = document.createElement("main")
  document.body.replaceChildren(pane)
  const items = new Items(pane)
  const login = { id: "login", kind: "login", label: "Example", fields: [] }
  let ids = ["key-one", "key-two"]
  const deletes: unknown[] = []
  const opens: unknown[] = []
  installChrome().runtimeAnswer = (message) => {
    const { request } = message as { request: { type: string; id: string } }
    if (request.type === "items") return { ok: { vault: "work", items: [login], counts: { login: ids.length } } }
    if (request.type === "item-remove") {
      deletes.push(request)
      return { error: { message: "Linked passkeys changed." } }
    }
    opens.push(request)
    const parent = request.id === login.id
    const item = parent ? login : { id: request.id, label: "Key", kind: "passkey", fields: [] }
    const passkeys = parent ? ids.map((id) => ({ item: { id }, rp_id: "example.com", created: "2026-01-01", credential_short: id })) : []
    return { ok: { item, passkeys, vault: "work" } }
  }
  const click = async (label: string) => {
    const button = [...pane.querySelectorAll("button")].find((b) => b.textContent?.includes(label))
    expect(button).toBeDefined()
    button!.click()
    await settle()
  }
  await items.render()
  expect(pane.querySelectorAll(".item")).toHaveLength(1)
  await click("2 passkeys")
  expect(pane.textContent).toContain("Created 2026-01-01")
  await click("key-two")
  expect(opens.at(-1)).toEqual({ type: "item", id: "key-two", vault: "work" })
  await click("Back to login")
  await click("Delete")
  expect(document.activeElement?.textContent).toBe("Delete login only")
  const dialog = pane.querySelector("dialog")!
  expect(dialog.getAttribute("aria-describedby")).toBe(dialog.querySelector("p")!.id)
  expect(dialog.querySelector("p")!.textContent).toContain("Passkeys you keep appear as separate items.")
  await click("Cancel")
  expect(document.activeElement).toBe(pane.querySelector("#delete-item"))
  await click("Delete")
  // happy-dom has no platform Escape handling. Simulate the native cancel and close.
  const dismissed = pane.querySelector("dialog")!
  if (dismissed.dispatchEvent(new Event("cancel", { cancelable: true }))) dismissed.close()
  await settle()
  expect(document.activeElement).toBe(pane.querySelector("#delete-item"))
  expect(deletes).toHaveLength(0)
  await click("Delete")
  await click("Delete login only")
  expect(deletes).toEqual([{ type: "item-remove", id: "login", vault: "work", delete_linked_passkeys: [] }])
  await click("Delete")
  ids = ["key-three"]
  await items.render()
  await click("Delete login and 2 passkeys")
  expect(deletes.at(-1)).toEqual({ type: "item-remove", id: "login", vault: "work", delete_linked_passkeys: ["key-one", "key-two"] })
  expect(pane.textContent).toContain("Linked passkeys changed.")
  expect(pane.textContent).toContain("key-three")
})
