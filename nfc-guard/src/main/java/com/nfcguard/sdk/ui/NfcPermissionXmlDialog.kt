package com.nfcguard.sdk.ui

import android.app.Activity
import android.graphics.Typeface
import android.view.ViewGroup
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.nfcguard.sdk.config.NfcGuardConfig
import com.nfcguard.sdk.model.RiskLevel
import com.nfcguard.sdk.model.SecurityScanReport

/**
 * Fallback Material [AlertDialog] presentation for XML/View-based Activities that do not host
 * [NfcGuardPermissionHost] in Jetpack Compose.
 */
internal object NfcPermissionXmlDialog {

    fun showScanningDialog(
        activity: Activity,
        tagPreview: String,
        onCancel: () -> Unit
    ): AlertDialog {
        return MaterialAlertDialogBuilder(activity)
            .setTitle("Scanning NFC Tag…")
            .setMessage(
                buildString {
                    append("Inspecting payload and checking link reputation before opening.")
                    if (tagPreview.isNotBlank()) {
                        append("\n\n").append(tagPreview)
                    }
                }
            )
            .setCancelable(false)
            .setNegativeButton("Cancel") { _, _ -> onCancel() }
            .show()
    }

    fun showPermissionDialog(
        activity: Activity,
        report: SecurityScanReport,
        config: NfcGuardConfig,
        onAllow: () -> Unit,
        onDeny: () -> Unit
    ): AlertDialog {
        val density = activity.resources.displayMetrics.density
        val pad = (16 * density).toInt()

        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, pad / 2)
        }

        val summaryView = TextView(activity).apply {
            text = buildReportText(report)
            textSize = 14f
        }
        container.addView(summaryView)

        val detailsToggle = TextView(activity).apply {
            text = "\n▸ Show Tag & NDEF Record Details (${report.tagDetails.records.size})"
            setTypeface(null, Typeface.BOLD)
            setPadding(0, pad / 2, 0, pad / 2)
        }
        val detailsBody = TextView(activity).apply {
            text = buildTechnicalDetailsText(report)
            textSize = 12f
            typeface = Typeface.MONOSPACE
            visibility = android.view.View.GONE
        }
        detailsToggle.setOnClickListener {
            val showing = detailsBody.visibility == android.view.View.VISIBLE
            detailsBody.visibility = if (showing) android.view.View.GONE else android.view.View.VISIBLE
            detailsToggle.text = if (showing) {
                "\n▸ Show Tag & NDEF Record Details (${report.tagDetails.records.size})"
            } else {
                "\n▾ Hide Tag & NDEF Record Details (${report.tagDetails.records.size})"
            }
        }
        container.addView(detailsToggle)
        container.addView(detailsBody)

        val requiresAck = config.requireExplicitConfirmOnHighRisk &&
            (report.overallRisk == RiskLevel.HIGH || report.overallRisk == RiskLevel.CRITICAL)
        val isBlocked = config.blockExecutionWhenCritical && report.overallRisk == RiskLevel.CRITICAL

        var ackBox: CheckBox? = null
        if (requiresAck && !isBlocked) {
            ackBox = CheckBox(activity).apply {
                text = "I understand the security warnings and want to open this tag."
                setPadding(0, pad / 2, 0, 0)
            }
            container.addView(ackBox)
        }

        val scrollView = ScrollView(activity).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
            addView(container)
        }

        val builder = MaterialAlertDialogBuilder(activity)
            .setTitle("NFC Security Scan: ${report.overallRisk.label}")
            .setView(scrollView)
            .setCancelable(false)
            .setNegativeButton(if (isBlocked) "Block & Close" else "Deny") { _, _ -> onDeny() }

        if (!isBlocked) {
            val allowLabel = if (report.overallRisk >= RiskLevel.HIGH) "Allow Anyway" else "Allow & Open"
            builder.setPositiveButton(allowLabel) { _, _ -> onAllow() }
        }

        val dialog = builder.show()
        if (ackBox != null) {
            val positiveBtn = dialog.getButton(AlertDialog.BUTTON_POSITIVE)
            positiveBtn?.isEnabled = false
            ackBox.setOnCheckedChangeListener { _, checked ->
                positiveBtn?.isEnabled = checked
            }
        }
        return dialog
    }

    private fun buildReportText(report: SecurityScanReport): String = buildString {
        append("Requested Action:\n")
        append(report.tagDetails.primaryActionSummary())
        append("\n\nSecurity Findings:\n")
        if (report.findings.isEmpty()) {
            append("• No threats or suspicious patterns detected.")
        } else {
            report.findings.forEach { f ->
                append("• [${f.severity.label}] ${f.title}: ${f.description}\n")
            }
        }
        if (report.onlineResults.isNotEmpty()) {
            append("\nOnline Reputation:\n")
            report.onlineResults.forEach { r ->
                append("• ${r.providerName}: ${r.verdict.name}")
                if (!r.details.isNullOrBlank()) append(" (${r.details})")
                append("\n")
            }
        }
    }.trim()

    private fun buildTechnicalDetailsText(report: SecurityScanReport): String = buildString {
        val td = report.tagDetails
        append("Tag ID: ${td.tagIdHex}\n")
        append("Tech: ${td.techList.joinToString().ifBlank { "Unknown" }}\n")
        append("Size: ${td.ndefMessageSizeBytes} bytes")
        td.isWritable?.let { append(" | Writable: $it") }
        append("\n")
        td.records.forEach { rec ->
            append("\n#${rec.index + 1} ${rec.tnfLabel} ${rec.typeName}\n")
            append("  ${rec.summary}\n")
            if (rec.rawPayloadHex.isNotBlank()) {
                append("  HEX: ${rec.rawPayloadHex}\n")
            }
        }
    }.trim()
}
