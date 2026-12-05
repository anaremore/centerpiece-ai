// Read-only Health Connect shim behind `NativeHealthConnectPlugin` (apps/mobile/src/bootstrap.ts).
//
// Emits exactly the `HealthConnectRecord` shapes of packages/mobile-bridge/src/healthBridge.ts:
//   { recordType: "StepsRecord", metadata: { id }, startTime, endTime, count }
//   { recordType: "SleepSessionRecord", metadata: { id }, startTime, endTime, stages: [{ startTime, endTime, stage }] }
//   { recordType: "RestingHeartRateRecord", metadata: { id }, time, beatsPerMinute }
//   { recordType: "ExerciseSessionRecord", metadata: { id }, startTime, endTime, exerciseType }
// Times are epoch milliseconds. Range checks and ids are done in TypeScript.
//
// Reads only, and only types whose read permission is already granted (otherwise `unavailable`;
// the permission sheet is requested by the app's settings screen, see apps/mobile/README.md).
// One type per call, records after `since`, at most `MAX_PAGES` pages. Nothing is logged.

package companion.shims

import androidx.health.connect.client.HealthConnectClient
import androidx.health.connect.client.permission.HealthPermission
import androidx.health.connect.client.records.ExerciseSessionRecord
import androidx.health.connect.client.records.Record
import androidx.health.connect.client.records.RestingHeartRateRecord
import androidx.health.connect.client.records.SleepSessionRecord
import androidx.health.connect.client.records.StepsRecord
import androidx.health.connect.client.request.ReadRecordsRequest
import androidx.health.connect.client.time.TimeRangeFilter
import com.getcapacitor.JSArray
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import java.time.Instant
import kotlin.reflect.KClass
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

@CapacitorPlugin(name = "HealthConnectBridge")
class HealthConnectBridgePlugin : Plugin() {
    companion object {
        private const val PAGE_SIZE = 1000
        private const val MAX_PAGES = 5

        private val TYPES: Map<String, KClass<out Record>> = mapOf(
            "StepsRecord" to StepsRecord::class,
            "SleepSessionRecord" to SleepSessionRecord::class,
            "RestingHeartRateRecord" to RestingHeartRateRecord::class,
            "ExerciseSessionRecord" to ExerciseSessionRecord::class,
        )
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private fun available(): Boolean =
        HealthConnectClient.getSdkStatus(context) == HealthConnectClient.SDK_AVAILABLE

    @PluginMethod
    fun isAvailable(call: PluginCall) {
        call.resolve(JSObject().put("available", available()))
    }

    @PluginMethod
    fun readRecords(call: PluginCall) {
        val recordType = call.getString("recordType") ?: return call.reject("invalid")
        val type = TYPES[recordType] ?: return call.reject("invalid")
        val since = call.getDouble("since") ?: return call.reject("invalid")
        if (since.isNaN() || since.isInfinite() || since < 0) return call.reject("invalid")
        if (!available()) return call.reject("unavailable")
        scope.launch {
            try {
                val client = HealthConnectClient.getOrCreate(context)
                val granted = client.permissionController.getGrantedPermissions()
                if (HealthPermission.getReadPermission(type) !in granted) return@launch call.reject("unavailable")
                val out = JSArray()
                var pageToken: String? = null
                var pages = 0
                do {
                    val response = client.readRecords(
                        ReadRecordsRequest(
                            recordType = type,
                            timeRangeFilter = TimeRangeFilter.after(Instant.ofEpochMilli(since.toLong())),
                            ascendingOrder = true,
                            pageSize = PAGE_SIZE,
                            pageToken = pageToken,
                        ),
                    )
                    for (record in response.records) encode(record)?.let { out.put(it) }
                    pageToken = response.pageToken
                    pages++
                } while (pageToken != null && pages < MAX_PAGES)
                call.resolve(JSObject().put("records", out))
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
        else -> null
    }

    override fun handleOnDestroy() {
        scope.cancel()
        super.handleOnDestroy()
    }
}
