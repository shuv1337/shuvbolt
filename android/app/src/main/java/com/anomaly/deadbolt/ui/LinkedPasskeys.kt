package com.anomaly.deadbolt.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.anomaly.deadbolt.state.LinkedPasskeyRules
import com.anomaly.deadbolt.ui.theme.Danger
import com.anomaly.deadbolt.ui.theme.Hairline
import com.anomaly.deadbolt.ui.theme.SurfaceDark
import com.anomaly.deadbolt.ui.theme.SurfaceRaised
import com.anomaly.deadbolt.ui.theme.TextMuted
import com.anomaly.deadbolt.ui.theme.TextPrimary
import uniffi.deadbolt_mobile.MobileItemDetail
import uniffi.deadbolt_mobile.MobileLinkedPasskey

/** A login's linked passkeys, or a passkey's login: each row opens the other item. */
@Composable
internal fun LinkedItems(item: MobileItemDetail, onOpen: (String) -> Unit) {
    if (item.passkeys.isNotEmpty()) {
        Label("Passkeys", modifier = Modifier.padding(top = 6.dp))
        item.passkeys.forEach { key ->
            LinkRow(key.rpId.ifEmpty { key.label }, LinkedPasskeyRules.detail(key)) { onOpen(key.id) }
        }
    }
    item.linkedLogin?.let { login ->
        Label("Login", modifier = Modifier.padding(top = 6.dp))
        LinkRow(login.label, null) { onOpen(login.id) }
    }
}

/** A login row's marker: a passkey, and how many when there are several. */
@Composable
internal fun PasskeyBadge(count: Int, icon: Modifier) {
    val spoken = if (count == 1) "1 passkey" else "$count passkeys"
    Row(Modifier.clearAndSetSemantics { contentDescription = spoken }, verticalAlignment = Alignment.CenterVertically) {
        Icon(kindIcon("passkey"), null, tint = TextMuted, modifier = icon)
        if (count > 1) Text(count.toString(), color = TextMuted, fontSize = 11.sp, modifier = Modifier.padding(start = 2.dp))
    }
}

@Composable
private fun LinkRow(title: String, detail: String?, onClick: () -> Unit) {
    Surface(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(12.dp),
        color = SurfaceRaised,
        border = BorderStroke(1.dp, Hairline),
    ) {
        Row(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(title, color = TextPrimary, fontSize = 15.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                detail?.let { Text(it, color = TextMuted, fontSize = 12.sp, maxLines = 2, overflow = TextOverflow.Ellipsis) }
            }
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = TextMuted, modifier = Modifier.size(18.dp))
        }
    }
}

/**
 * Asks whether a login's [passkeys] go with it. [onDelete] gets none, which
 * keeps and unlinks them, or exactly the ones shown: Rust refuses if they changed.
 */
@Composable
internal fun LinkedDeleteDialog(
    label: String,
    passkeys: List<MobileLinkedPasskey>,
    onDismiss: () -> Unit,
    onDelete: (List<String>) -> Unit,
) {
    val both = if (passkeys.size == 1) "Delete login and passkey" else "Delete login and ${passkeys.size} passkeys"
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = SurfaceDark,
        title = { Text("Delete “$label”?", color = TextPrimary) },
        text = {
            Text(
                "This applies to every device in this vault. Passkeys you keep appear as separate items.",
                color = TextMuted,
                fontSize = 14.sp,
            )
        },
        confirmButton = {
            Column(horizontalAlignment = Alignment.End) {
                TextButton(onClick = { onDelete(emptyList()) }) {
                    Text("Delete login only", color = TextPrimary, fontWeight = FontWeight.SemiBold)
                }
                TextButton(onClick = { onDelete(passkeys.map { it.id }) }) { Text(both, color = Danger) }
                TextButton(onClick = onDismiss) { Text("Cancel", color = TextMuted) }
            }
        },
    )
}
