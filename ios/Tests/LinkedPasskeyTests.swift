import XCTest
@testable import Deadbolt

/// One account is one row: a login with its linked passkeys in the list,
/// and what deleting it asks and sends.
final class LinkedPasskeyTests: XCTestCase {
    private func passkey(_ id: String, rpId: String = "example.com", created: String? = nil) -> MobileLinkedPasskey {
        MobileLinkedPasskey(
            id: id, shortId: String(id.prefix(4)), label: "Example key", username: "octo", rpId: rpId,
            created: created, credentialShort: "Zm9vYmFy"
        )
    }

    private func summary(_ id: String, kind: String = "login", passkeys: [MobileLinkedPasskey] = []) -> MobileItemSummary {
        MobileItemSummary(
            id: id, shortId: id, vaultId: "v", kind: kind, label: "Example", detail: "octo", favorite: false, tags: [],
            deletedAt: nil, hasTotp: false, unconfirmed: false, rpUnknown: false, passkeys: passkeys
        )
    }

    private func detail(
        _ id: String, kind: String, fields: [MobileField] = [], passkeys: [MobileLinkedPasskey] = []
    ) -> MobileItemDetail {
        MobileItemDetail(
            id: id, shortId: id, vaultId: "v", kind: kind, name: nil, label: "Example", detail: nil, fields: fields,
            favorite: false, tags: [], hasTotp: false, passwordChanged: nil, deletedAt: nil,
            passkeys: passkeys, linkedLogin: nil
        )
    }

    // MARK: List

    func testGroupedPasskeysKeepTheirFilterAndTheirOpenScreen() {
        let items = [summary("login", passkeys: [passkey("key1")]), summary("note", kind: "note")]
        XCTAssertEqual(Set(ItemListing.kinds(of: items)), ["login", "passkey", "note"])
        XCTAssertEqual(Set(ItemListing.kinds(of: [summary("login")])), ["login"])
        XCTAssertEqual(ItemListing.kinds(of: [summary("p", kind: "passkey")]), ["passkey"])

        let listing = ItemListing(items: items, kinds: [], tags: [], deleted: 0)
        XCTAssertTrue(listing.holds("login"))
        XCTAssertTrue(listing.holds("key1"), "a passkey under its login isn't gone")
        XCTAssertFalse(listing.holds("key2"))
    }

    func testAPasskeyRowNamesItsSiteAndWhatTellsItApart() {
        XCTAssertEqual(LinkedPasskeyRow.title(passkey("key1")), "example.com")
        XCTAssertEqual(LinkedPasskeyRow.title(passkey("key1", rpId: "")), "Example key")
        XCTAssertEqual(LinkedPasskeyRow.detail(passkey("key1")), "octo · Zm9vYmFy")
        let dated = LinkedPasskeyRow.detail(passkey("key1", created: "2026-12-01"))
        XCTAssertTrue(dated.contains("2026"))
        XCTAssertTrue(dated.hasSuffix("Zm9vYmFy"))
    }

    // MARK: Delete

    func testOnlyALoginWithPasskeysAsks() {
        XCTAssertNil(LinkedDeletion(summary("login")))
        XCTAssertNil(LinkedDeletion(summary("key1", kind: "passkey")))
        XCTAssertNil(LinkedDeletion(detail("login", kind: "login")))
        XCTAssertNotNil(LinkedDeletion(detail("login", kind: "login", passkeys: [passkey("key1")])))
    }

    func testTheChoiceSendsNoPasskeysOrExactlyTheOnesShown() throws {
        let pending = try XCTUnwrap(LinkedDeletion(summary("login", passkeys: [passkey("key1"), passkey("key2")])))
        XCTAssertEqual(pending.itemId, "login")
        XCTAssertEqual(pending.vaultId, "v")
        XCTAssertEqual(pending.deletePasskeyIds(.loginOnly), [])
        XCTAssertEqual(pending.deletePasskeyIds(.withPasskeys), ["key1", "key2"])
    }

    // MARK: The link field

    @MainActor
    func testTheLinkIsNeverAField() {
        let link = MobileField(name: "linked-login", kind: "text", value: String(repeating: "a", count: 32))
        let passkey = detail("key1", kind: "passkey", fields: [MobileField(name: "rp-id", kind: "text", value: "example.com"), link])
        XCTAssertFalse(ItemEditorView.fields(kind: "passkey", editing: passkey).contains { $0.name == "linked-login" })
        XCTAssertEqual(ItemDetailView.visibleFields(of: passkey).map(\.name), ["rp-id"])

        // Only a passkey's: a login's own field of that name is the user's.
        let login = detail("login", kind: "login", fields: [link])
        XCTAssertTrue(ItemEditorView.fields(kind: "login", editing: login).contains { $0.name == "linked-login" })
        XCTAssertEqual(ItemDetailView.visibleFields(of: login).map(\.name), ["linked-login"])
    }
}
