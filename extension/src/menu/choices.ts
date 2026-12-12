import type { FieldRole, MenuPasskey } from "../messages"
import type { Account } from "../protocol"

type Method = { account: Account } | { provider: Account } | { passkey: MenuPasskey }
export type Group = { account: Account; methods: Method[]; count: number }

/** Both the background's size estimate and the menu use the final, narrowed
 * login list. A key whose exact parent isn't here keeps its own row. */
export function loginRows(accounts: Account[], focused: FieldRole, keys: MenuPasskey[] = []): (Method | Group)[] {
  const children = new Map(accounts.map((a) => [a.ref, [] as MenuPasskey[]]))
  const rows: (Method | Group)[] = []
  for (const passkey of keys) {
    const group = passkey.parent && children.get(passkey.parent)
    if (group) group.push(passkey)
    else rows.push({ passkey })
  }
  for (const account of accounts) {
    const methods: Method[] = []
    if (!account.signIn || (account.hasPassword && focused !== "otp")) methods.push({ account })
    if (account.signIn) methods.push({ provider: account })
    const linked = children.get(account.ref)!
    if (!linked.length) rows.push(...methods)
    else {
      for (const passkey of linked) methods.push({ passkey })
      rows.push({ account, methods, count: linked.length })
    }
  }
  return rows
}
