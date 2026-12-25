package com.bghorizon.v2rayngconvert

import java.nio.charset.StandardCharsets
import java.util.UUID

internal data class ConversionOutcome(
    val converted: Int = 0,
    val skipped: Int = 0,
    val warnings: Int = 0,
    val groupName: String? = null,
    val error: String? = null,
    val changed: Boolean = false,
)

internal object CustomXrayConversion {

    fun convertSelected(viewModel: Any): ConversionOutcome {
        return try {
            val sourceId = TargetBridge.selectedGroupId(viewModel)
            if (sourceId.isBlank()) {
                return ConversionOutcome(
                    error = TargetBridge.getString(R.string.toast_select_group_first)
                )
            }

            val sourceItem = TargetBridge.decodeSubscription(sourceId)
                ?: return ConversionOutcome(
                    error = TargetBridge.getString(R.string.toast_subscription_not_found)
                )
            val sourceRemarks = (TargetBridge.getFieldValue(sourceItem, "remarks") as? String).orEmpty()
            val groupSuffix = TargetBridge.getString(R.string.xray_group_suffix)
            if (sourceRemarks.endsWith(groupSuffix)) {
                return ConversionOutcome(
                    error = TargetBridge.getString(R.string.toast_select_source_subscription)
                )
            }

            val displayName = sourceRemarks.ifBlank {
                TargetBridge.getString(R.string.fallback_subscription_name)
            }
            val groupName = TargetBridge.getString(R.string.xray_group_name, displayName)
            val targetId = resolveTargetGroupId(sourceId, groupName)
            val targetExisted = TargetBridge.decodeSubscription(targetId) != null

            val converted = mutableListOf<Pair<String, Any>>()
            var skippedCount = 0
            var warningCount = 0
            var customFound = 0

            val sourceGuids = TargetBridge.decodeServerList(sourceId)
            for (guid in sourceGuids) {
                val profile = TargetBridge.decodeServerConfig(guid) ?: continue
                val configType = TargetBridge.configTypeName(profile)
                if (configType != "CUSTOM" && configType != "CUSTOM_OUTBOUND") continue

                customFound++
                val raw = TargetBridge.decodeServerRaw(guid)
                if (raw.isNullOrBlank()) {
                    skippedCount++
                    continue
                }

                val baseRemarks = TargetBridge.profileRemarks(profile).trim().ifBlank {
                    TargetBridge.getString(R.string.fallback_xray_name)
                }
                val parsed = XrayConfigConverter.convert(raw, baseRemarks) { base, tag, ordinal ->
                    formatTaggedRemarks(base, tag, ordinal)
                }
                skippedCount += parsed.skipped.size
                warningCount += parsed.warnings.size

                for (item in parsed.converted) {
                    val newProfile = buildProfile(item, targetId)
                    val newGuid = TargetBridge.newGuid()
                    converted += newGuid to newProfile
                }
            }

            if (converted.isNotEmpty()) {
                val subscription = TargetBridge.decodeSubscription(targetId)
                    ?: TargetBridge.newSubscriptionItem(groupName)
                TargetBridge.setFieldValue(subscription, "remarks", groupName)
                TargetBridge.setFieldValue(subscription, "url", "")
                TargetBridge.encodeSubscription(targetId, subscription)

                // MmkvManager.saveServerProfiles inserts keys at index 0 while iterating,
                // so publish the map in reverse order to keep the source order.
                val publishMap = LinkedHashMap<String, Any>(converted.size)
                converted.asReversed().forEach { (guid, profile) -> publishMap[guid] = profile }
                TargetBridge.saveServerProfiles(publishMap, targetId)
                TargetBridge.logInfo(
                    "Converted ${converted.size} profile(s); skipped=$skippedCount warnings=$warningCount"
                )
                return ConversionOutcome(
                    converted = converted.size,
                    skipped = skippedCount,
                    warnings = warningCount,
                    groupName = groupName,
                    changed = true,
                )
            }

            if (targetExisted) {
                val oldGuids = TargetBridge.decodeServerList(targetId)
                if (oldGuids.isNotEmpty()) {
                    TargetBridge.removeServers(oldGuids, targetId)
                }
            }

            val message = when {
                customFound == 0 -> TargetBridge.getString(R.string.toast_no_custom_profiles)
                skippedCount > 0 -> TargetBridge.getString(
                    R.string.toast_no_profiles_converted_skipped,
                    skippedCount
                )

                else -> TargetBridge.getString(R.string.toast_no_convertible_outbounds)
            }
            return ConversionOutcome(
                converted = 0,
                skipped = skippedCount,
                warnings = warningCount,
                groupName = groupName.takeIf { targetExisted },
                changed = targetExisted,
                error = message,
            )
        } catch (e: Exception) {
            TargetBridge.logWarning("Conversion failed", e)
            ConversionOutcome(
                error = TargetBridge.getString(
                    R.string.toast_conversion_failed,
                    e.javaClass.simpleName
                )
            )
        }
    }

    fun buildOutcomeMessage(outcome: ConversionOutcome): String {
        if (!outcome.error.isNullOrBlank()) {
            return outcome.error
        }
        val groupName = outcome.groupName.orEmpty()
        val extras = buildList {
            if (outcome.skipped > 0) {
                add(TargetBridge.getString(R.string.toast_skipped_count, outcome.skipped))
            }
            if (outcome.warnings > 0) {
                add(TargetBridge.getString(R.string.toast_warning_count, outcome.warnings))
            }
        }
        return if (extras.isEmpty()) {
            TargetBridge.getString(
                R.string.toast_converted_profiles,
                outcome.converted,
                groupName
            )
        } else {
            TargetBridge.getString(
                R.string.toast_converted_profiles_details,
                outcome.converted,
                groupName,
                extras.joinToString(", ")
            )
        }
    }

    private fun formatTaggedRemarks(base: String, tag: String?, ordinal: Int): String {
        val cleanTag = tag?.trim()?.takeIf { it.isNotEmpty() }
        val activeBase = base.trim().ifBlank {
            TargetBridge.getString(R.string.fallback_xray_name)
        }
        return if (cleanTag != null) {
            TargetBridge.getString(R.string.xray_remarks_with_tag, activeBase, cleanTag)
        } else {
            TargetBridge.getString(R.string.xray_remarks_with_index, activeBase, ordinal + 1)
        }
    }

    private fun resolveTargetGroupId(sourceId: String, groupName: String): String {
        val deterministic = "xray_" + UUID.nameUUIDFromBytes(
            "xray-convert:$sourceId".toByteArray(StandardCharsets.UTF_8)
        ).toString().replace("-", "")
        if (TargetBridge.decodeSubscription(deterministic) != null) return deterministic

        // Reuse an existing generated group created by an earlier version or manually.
        TargetBridge.decodeSubscriptions().firstOrNull {
            it.guid != sourceId && it.remarks == groupName
        }?.let { return it.guid }
        return deterministic
    }

    private fun buildProfile(item: ConvertedOutbound, targetSubscriptionId: String): Any {
        val profile = TargetBridge.createProfile(item.draft.configType)
        for ((field, value) in item.draft.fields) {
            if (value != null) {
                TargetBridge.setFieldValue(profile, field, value)
            }
        }
        TargetBridge.setFieldValue(profile, "subscriptionId", targetSubscriptionId)
        TargetBridge.setFieldValue(profile, "remarks", item.remarks)
        TargetBridge.setFieldValue(
            profile,
            "description",
            createDescription(
                item.draft.fields["server"] as? String,
                item.draft.fields["serverPort"] as? String
            )
        )
        return profile
    }

    private fun createDescription(server: String?, port: String?): String {
        if (server.isNullOrBlank() && port.isNullOrBlank()) return ""
        val addressPart = when {
            server == null -> ""
            server.contains(":") -> server.split(":").take(2).joinToString(":", postfix = ":***")
            server.contains(".") -> server.split(".").dropLast(1).joinToString(".", postfix = ".***")
            else -> "***"
        }
        return "$addressPart : ${port.orEmpty()}"
    }
}
