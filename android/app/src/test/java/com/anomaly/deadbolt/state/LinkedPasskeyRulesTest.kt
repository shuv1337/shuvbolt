package com.anomaly.deadbolt.state

import com.anomaly.deadbolt.ui.editorFields
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Test
import uniffi.deadbolt_mobile.MobileField
import uniffi.deadbolt_mobile.MobileItemDetail
import uniffi.deadbolt_mobile.MobileLinkedPasskey

class LinkedPasskeyRulesTest {
    private fun passkey(username: String?, created: String? = null, credentialShort: String = "Zm9vYmFy") =
        MobileLinkedPasskey(
            id = "id",
            shortId = "abcd",
            label = "Example key",
            username = username,
            rpId = "example.com",
            created = created,
            credentialShort = credentialShort,
        )

    private fun item(kind: String, fields: List<MobileField>) = MobileItemDetail(
        id = "id",
        shortId = "id",
        vaultId = "v",
        kind = kind,
        name = null,
        label = "Example",
        detail = null,
        fields = fields,
        favorite = false,
        tags = emptyList(),
        hasTotp = false,
        passwordChanged = null,
        deletedAt = null,
        passkeys = emptyList(),
        linkedLogin = null,
    )

    @Test
    fun detailLeavesOutWhatIsBlank() {
        assertEquals("octo · Created 2026-12-01 · Zm9vYmFy", LinkedPasskeyRules.detail(passkey("octo", "2026-12-01")))
        assertEquals("Zm9vYmFy", LinkedPasskeyRules.detail(passkey("")))
        assertEquals("Zm9vYmFy", LinkedPasskeyRules.detail(passkey(" ", "")))
        assertEquals("abcd", LinkedPasskeyRules.detail(passkey(null, credentialShort = "")))
    }

    @Test
    fun onlyAPasskeysLinkIsHidden() {
        val fields = listOf(MobileField("rp-id", "text", "example.com"), MobileField("linked-login", "text", "a".repeat(32)))
        fun shown(kind: String) = ItemFieldRules.visibleDetailFields(kind, fields, null).map { it.name }.toSet()
        fun edited(kind: String) = editorFields(kind, null, item(kind, fields)).map { it.name }.toSet()
        assertEquals(setOf("rp-id"), shown("passkey"))
        assertEquals(setOf("rp-id"), edited("passkey"))
        // A login's own field of that name is the user's.
        assertEquals(setOf("rp-id", "linked-login"), shown("login"))
        assertEquals(setOf("rp-id", "linked-login"), edited("login"))
    }

    @Test
    fun aRefusedDeleteRefreshesBeforeItsErrorShows() = runBlocking {
        val refused = IllegalStateException("linked passkeys changed; review them and try again")
        suspend fun run(passkeyIds: List<String>, failure: Throwable?): Pair<Int, Throwable?> {
            var refreshes = 0
            val thrown = runCatching {
                LinkedPasskeyRules.deleting(passkeyIds, refresh = { refreshes++ }) { failure?.let { throw it } }
            }.exceptionOrNull()
            return refreshes to thrown
        }
        val (refreshes, thrown) = run(listOf("key"), refused)
        assertEquals(1, refreshes)
        assertSame(refused, thrown)
        // Without passkeys there's no consent to go stale; a delete that worked refreshes on its own.
        assertEquals(0 to refused, run(emptyList(), refused))
        assertEquals(0 to null, run(listOf("key"), null))
    }
}
