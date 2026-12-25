package com.anomaly.deadbolt.state

import uniffi.deadbolt_mobile.MobileLinkedPasskey

/** Linked passkeys' rules, free of Android so they're unit tested. */
internal object LinkedPasskeyRules {
    /**
     * A passkey's reference to its login (`deadbolt_core::accounts::is_link`).
     * Rust leaves it out of what it sends, and it never becomes a field here.
     */
    fun isLink(kind: String, field: String): Boolean = kind == "passkey" && field == "linked-login"

    /** What tells one passkey from another for the same site. */
    fun detail(key: MobileLinkedPasskey): String = listOfNotNull(
        key.username,
        key.created?.takeIf { it.isNotBlank() }?.let { "Created $it" },
        key.credentialShort.ifBlank { key.shortId },
    ).filter { it.isNotBlank() }.joinToString(" · ")

    /**
     * Runs [delete]. Rust refuses when a login's passkeys aren't the ones the
     * user was shown, so a failure that named any runs [refresh] first: the
     * error then appears over the passkeys linked now.
     */
    suspend fun deleting(passkeyIds: List<String>, refresh: suspend () -> Unit, delete: suspend () -> Unit) {
        try {
            delete()
        } catch (e: Throwable) {
            if (passkeyIds.isNotEmpty()) refresh()
            throw e
        }
    }
}
