// Read-only Health Connect shim behind `NativeHealthConnectPlugin` (apps/mobile/src/bootstrap.ts).
//
// Emits exactly the record shapes of packages/mobile-bridge/src/healthBridge.ts (`HealthConnectRecord`)
// and nutritionBridge.ts (`HealthConnectNutritionRecord`):
//   { recordType: "StepsRecord", metadata: { id }, startTime, endTime, count }
//   { recordType: "SleepSessionRecord", metadata: { id }, startTime, endTime, stages: [{ startTime, endTime, stage }] }
//   { recordType: "RestingHeartRateRecord", metadata: { id }, time, beatsPerMinute }
//   { recordType: "ExerciseSessionRecord", metadata: { id }, startTime, endTime, exerciseType }
//   { recordType: "WeightRecord", metadata: { id }, time, weightKg }
//   { recordType: "NutritionRecord", metadata: { id, lastModifiedTime }, startTime, endTime, mealType,
//     energyKcal?, proteinG?, carbsG?, fatG? }
// Times are epoch milliseconds. Range checks, ids and day totals are done in TypeScript.
//
// Reads only, never writes, and only the types whose read permission the user granted in Health
// Connect's own sheet (`requestPermissions`); a type not granted is skipped, not an error. A food
// diary app (e.g. MyFitnessPal) shares meals once the user allows it in Health Connect; nothing
// here talks to that app. `readDelta` returns records at or after `sinceIso`, oldest first, at
// most `limit`. Nothing is logged; errors are fixed codes.

package companion.shims

import androidx.activity.result.ActivityResult
import androidx.health.connect.client.HealthConnectClient
import androidx.health.connect.client.PermissionController
import androidx.health.connect.client.permission.HealthPermission
import androidx.health.connect.client.records.ExerciseSessionRecord
import androidx.health.connect.client.records.NutritionRecord
import androidx.health.connect.client.records.Record
import androidx.health.connect.client.records.RestingHeartRateRecord
import androidx.health.connect.client.records.SleepSessionRecord
import androidx.health.connect.client.records.StepsRecord
import androidx.health.connect.client.records.WeightRecord
import androidx.health.connect.client.request.ReadRecordsRequest
import androidx.health.connect.client.time.TimeRangeFilter
import com.getcapacitor.JSArray
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.ActivityCallback
import com.getcapacitor.annotation.CapacitorPlugin
import java.time.Instant
import java.time.format.DateTimeParseException
import kotlin.reflect.KClass
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

@CapacitorPlugin(name = "HealthConnect")
class HealthConnectPlugin : Plugin() {
    companion object {
        private const val MAX_PAGE_SIZE = 1000
        private const val MAX_LIMIT = 5000

        /** Wire name -> record class. The read permissions asked for are exactly these. */
        private val TYPES: Map<String, KClass<out Record>> = linkedMapOf(
            "StepsRecord" to StepsRecord::class,
            "SleepSessionRecord" to SleepSessionRecord::class,
            "RestingHeartRateRecord" to RestingHeartRateRecord::class,
            "ExerciseSessionRecord" to ExerciseSessionRecord::class,
            "WeightRecord" to WeightRecord::class,
            "NutritionRecord" to NutritionRecord::class,
        )

        private val READ_PERMISSIONS: Set<String> =
            TYPES.values.map { HealthPermission.getReadPermission(it) }.toSet()
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private fun sdkStatus(): Int = HealthConnectClient.getSdkStatus(context)

    private fun available(): Boolean = sdkStatus() == HealthConnectClient.SDK_AVAILABLE

    @PluginMethod
    fun isAvailable(call: PluginCall) {
        val status = sdkStatus()
        call.resolve(
            JSObject()
                .put("available", status == HealthConnectClient.SDK_AVAILABLE)
                .put("needsUpdate", status == HealthConnectClient.SDK_UNAVAILABLE_PROVIDER_UPDATE_REQUIRED),
        )
    }

    /** Granted read permissions, as wire type names. */
    private suspend fun grantedTypes(): List<String> {
        val granted = HealthConnectClient.getOrCreate(context).permissionController.getGrantedPermissions()
        return TYPES.filter { (_, type) -> HealthPermission.getReadPermission(type) in granted }.keys.toList()
    }

    private fun grantedResult(types: List<String>): JSObject {
        val out = JSArray()
        for (type in types) out.put(type)
        return JSObject().put("granted", out)
    }

    @PluginMethod
    override fun checkPermissions(call: PluginCall) {
        if (!available()) return call.resolve(grantedResult(emptyList()))
        scope.launch {
            try {
                call.resolve(grantedResult(grantedTypes()))
            } catch (_: Exception) {
                call.reject("unavailable")
            }
        }
    }

    /** Health Connect's own permission sheet for the read types above. Never asks for write. */
    @PluginMethod
    override fun requestPermissions(call: PluginCall) {
        if (!available()) return call.reject("unavailable")
        val intent = try {
            PermissionController.createRequestPermissionResultContract().createIntent(context, READ_PERMISSIONS)
        } catch (_: Exception) {
            return call.reject("unavailable")
        }
        startActivityForResult(call, intent, "permissionsResult")
    }

    @ActivityCallback
    private fun permissionsResult(call: PluginCall?, @Suppress("UNUSED_PARAMETER") result: ActivityResult) {
        if (call == null) return
        // The sheet's own result can be partial; what counts is what Health Connect now holds.
        scope.launch {
            try {
                call.resolve(grantedResult(grantedTypes()))
            } catch (_: Exception) {
                call.reject("unavailable")
            } finally {
                bridge.releaseCall(call)
            }
        }
    }

    @PluginMethod
    fun readDelta(call: PluginCall) {
        val sinceIso = call.getString("sinceIso") ?: return call.reject("invalid")
        val since = try {
            Instant.parse(sinceIso)
        } catch (_: DateTimeParseException) {
            return call.reject("invalid")
        }
        val limit = call.getInt("limit") ?: return call.reject("invalid")
        if (limit < 1 || limit > MAX_LIMIT) return call.reject("invalid")
        val asked: List<String> = try {
            call.getArray("recordTypes")?.toList<String>()
        } catch (_: Exception) {
            null
        } ?: return call.reject("invalid")
        if (asked.isEmpty() || asked.any { it !in TYPES }) return call.reject("invalid")
        if (!available()) return call.reject("unavailable")
        scope.launch {
            try {
                val client = HealthConnectClient.getOrCreate(context)
                val granted = client.permissionController.getGrantedPermissions()
                val out = JSArray()
                var count = 0
                var hasMore = false
                for (name in asked.distinct()) {
                    val type = TYPES.getValue(name)
                    if (HealthPermission.getReadPermission(type) !in granted) continue
                    var pageToken: String? = null
                    do {
                        val room = limit - count
                        if (room <= 0) {
                            hasMore = true
                            break
                        }
                        val response = client.readRecords(
                            ReadRecordsRequest(
                                recordType = type,
                                timeRangeFilter = TimeRangeFilter.after(since.minusMillis(1)),
                                ascendingOrder = true,
                                pageSize = minOf(room, MAX_PAGE_SIZE),
                                pageToken = pageToken,
                            ),
                        )
                        for (record in response.records) {
                            if (count >= limit) {
                                hasMore = true
                                break
                            }
                            encode(record)?.let {
                                out.put(it)
                                count++
                            }
                        }
                        pageToken = response.pageToken
                    } while (pageToken != null && count < limit)
                    if (pageToken != null) hasMore = true
                }
                call.resolve(JSObject().put("records", out).put("hasMore", hasMore))
            } catch (_: Exception) {
                call.reject("unavailable")
            }
        }
    }

    private fun millis(instant: Instant): Long = instant.toEpochMilli()

    private fun base(recordType: String, id: String): JSObject =
        JSObject().put("recordType", recordType).put("metadata", JSObject().put("id", id))

    private fun encode(record: Record): JSObject? = when (record) {
        is StepsRecord -> base("StepsRecord", record.metadata.id)
            .put("startTime", millis(record.startTime))
            .put("endTime", millis(record.endTime))
            .put("count", record.count)
        is SleepSessionRecord -> {
            val stages = JSArray()
            for (stage in record.stages) {
                stages.put(
                    JSObject()
                        .put("startTime", millis(stage.startTime))
                        .put("endTime", millis(stage.endTime))
                        .put("stage", stage.stage),
                )
            }
            base("SleepSessionRecord", record.metadata.id)
                .put("startTime", millis(record.startTime))
                .put("endTime", millis(record.endTime))
                .put("stages", stages)
        }
        is RestingHeartRateRecord -> base("RestingHeartRateRecord", record.metadata.id)
            .put("time", millis(record.time))
            .put("beatsPerMinute", record.beatsPerMinute)
        is ExerciseSessionRecord -> base("ExerciseSessionRecord", record.metadata.id)
            .put("startTime", millis(record.startTime))
            .put("endTime", millis(record.endTime))
            .put("exerciseType", record.exerciseType)
        is WeightRecord -> base("WeightRecord", record.metadata.id)
            .put("time", millis(record.time))
            .put("weightKg", record.weight.inKilograms)
        is NutritionRecord -> {
            // Only the four figures the companion uses; food names and micronutrients stay on the phone.
            val out = JSObject()
                .put("recordType", "NutritionRecord")
                .put(
                    "metadata",
                    JSObject()
                        .put("id", record.metadata.id)
                        .put("lastModifiedTime", millis(record.metadata.lastModifiedTime)),
                )
                .put("startTime", millis(record.startTime))
                .put("endTime", millis(record.endTime))
                .put("mealType", record.mealType)
            record.energy?.let { out.put("energyKcal", it.inKilocalories) }
            record.protein?.let { out.put("proteinG", it.inGrams) }
            record.totalCarbohydrate?.let { out.put("carbsG", it.inGrams) }
            record.totalFat?.let { out.put("fatG", it.inGrams) }
            out
        }
        else -> null
    }

    override fun handleOnDestroy() {
        scope.cancel()
        super.handleOnDestroy()
    }
}
