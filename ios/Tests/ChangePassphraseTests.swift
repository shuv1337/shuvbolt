import XCTest
@testable import Deadbolt

final class ChangePassphraseTests: XCTestCase {
    func testRequiresCurrentAndMatchingNewPassphrases() {
        var draft = ChangePassphraseDraft()
        XCTAssertFalse(draft.ready)
        draft.replacement = "new phrase"
        XCTAssertFalse(draft.mismatch)
        draft.confirmation = draft.replacement
        XCTAssertFalse(draft.ready)
        draft.current = "current"
        XCTAssertTrue(draft.ready)
        draft.confirmation = "new phrase "
        XCTAssertTrue(draft.mismatch)
        XCTAssertFalse(draft.ready)
        draft.confirmation = ""
        XCTAssertFalse(draft.ready)
        XCTAssertFalse(draft.mismatch)
    }

    func testConfirmationMustMatchTheBytesUsedToDeriveTheKey() {
        var draft = ChangePassphraseDraft(current: "old", replacement: "Café vault", confirmation: "Cafe\u{301} vault")
        XCTAssertTrue(draft.mismatch)
        XCTAssertFalse(draft.ready)
        draft.confirmation = draft.replacement
        XCTAssertTrue(draft.ready)
        draft = ChangePassphraseDraft()
        XCTAssertTrue(draft.current.isEmpty && draft.replacement.isEmpty && draft.confirmation.isEmpty)
        XCTAssertFalse(draft.ready)
    }
}
