import { expect, test } from "bun:test"
import { loginRows } from "../src/menu/choices"
import { matches } from "../src/menu/rows"
import { ACCOUNTS } from "./chrome"

const account = { ...ACCOUNTS[0], signIn: { provider: "google", account: "linked-account" } }
const key = { ref: `${"a".repeat(64)}:${"7".repeat(32)}`, parent: account.ref, username: "child-only", vault: account.vault }

test("one searchable group retains the password, provider and individual keys in order", () => {
  const second = { ...key, ref: `${"a".repeat(64)}:${"8".repeat(32)}`, username: "other-key" }
  const rows = loginRows([account], "email", [key, second])
  expect(rows).toEqual([{ account, count: 2, methods: [{ account }, { provider: account }, { passkey: key }, { passkey: second }] }])
  for (const q of ["child-only", "other-key", "alex", "linked-account", "google"]) expect(matches(rows[0], q)).toBe(true)
  expect(matches(rows[0], "missing")).toBe(false)
  const provider = { ...account, hasPassword: false }
  expect(loginRows([provider], "password", [key])).toEqual([{ account: provider, count: 1, methods: [{ provider }, { passkey: key }] }])
  expect(loginRows([account], "email")).toEqual([{ account }, { provider: account }])
})

test("a missing parent, same item ID in another vault or no link never collapses independent choices", () => {
  const sameName = { ...ACCOUNTS[0], username: key.username }
  const other = { ...sameName, ref: sameName.ref.replace(/^a+/, "b".repeat(64)) }
  const unlinked = { ...key, parent: undefined }
  expect(loginRows([], "email", [key])).toEqual([{ passkey: key }])
  expect(loginRows([other], "email", [key])).toEqual([{ passkey: key }, { account: other }])
  expect(loginRows([sameName], "email", [unlinked])).toEqual([{ passkey: unlinked }, { account: sameName }])
})
