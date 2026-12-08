// Periodic, read-only Health Connect check (Issue #89), opt-in from Settings → Devices.
//
// - Scheduled by `HealthConnectPlugin.enableBackgroundSync` as one unique `PeriodicWorkRequest`
//   (every 4 h, flex 1 h, `ExistingPeriodicWorkPolicy.KEEP`) that runs only on a connected network
//   with the battery not low, so Android batches it into a Doze maintenance window.
// - It does no network I/O at all: it asks Health Connect (on-device IPC) what changed since its
//   stored changes token (`getChanges`). Nothing changed → `Result.success()` at once, nothing
//   written. Health Connect missing, `READ_HEALTH_DATA_IN_BACKGROUND` not granted, or no read type
//   granted → also success at once, before anything is read.
// - New or edited records of the per-record types (steps, sleep, resting HR, workouts, weight) are
//   encoded exactly as `readDelta` encodes them and sealed with AES-256-GCM under a non-extractable
//   AndroidKeyStore key into one bounded file in `noBackupFilesDir` (never backed up or transferred,
//   never shared storage). The app takes them (`consumeBackgroundRecords`) on its next sync, where
//   TypeScript keeps only the ones its own catch-up window can no longer reach and seals them into
//   the encrypted outbox. Meals are not staged: they are summed per whole local day and re-read on
//   every foreground sync.
// - Each `getChanges` page is committed on its own (its records and the token after it, together,
//   under the store lock). A page that does not fit the buffer stops the run there: the token stays
//   after the last page committed, so nothing is skipped and a backlog larger than the buffer
//   drains page by page as the app empties it. Expired token (30 days): a new one, and the
//   foreground catch-up window covers what it can.
// - Disable / unpair / forget-recent while a run is in flight: they bump the store's generation
//   under the same lock, and the run's commit (which checks the generation and `isStopped` inside
//   that lock) then writes nothing and never touches the Keystore, so a wiped key, buffer or token
//   cannot come back.
// - Never writes to Health Connect, never logs, never retries in a loop (every failure is a quiet
//   success; the next period tries again). Cancellation is rethrown, never swallowed.
// - Key in TEE, not StrongBox, on purpose: this key seals blobs of up to 1 MiB from a background
//   job with an execution deadline, and StrongBox is a separate secure chip that Android documents
//   as slower and more resource constrained than the TEE, meant for small payloads (the pairing
//   values in `DeviceSecureStoragePlugin` use StrongBox else TEE). A TEE key is still hardware
//   backed and non-extractable. Not measured on a device.

package companion.shims

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.health.connect.client.HealthConnectClient
import androidx.health.connect.client.changes.UpsertionChange
import androidx.health.connect.client.permission.HealthPermission
import androidx.health.connect.client.request.ChangesTokenRequest
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.io.File
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.CancellationException
import org.json.JSONArray
import org.json.JSONObject

class HealthConnectBackgroundWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    companion object {
        /** Unique work name. Generic: no brand. */
        const val WORK_NAME = "health_connect_background_read"
        const val REPEAT_HOURS = 4L
        const val FLEX_HOURS = 1L
        /** `getChanges` pages per run (Health Connect returns up to 1000 changes per page). */
        private const val MAX_PAGES = 5

        /** Blocking (waits for WorkManager to record it): call off the main thread. */
        fun schedule(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .setRequiresBatteryNotLow(true)
                .build()
            val request = PeriodicWorkRequestBuilder<HealthConnectBackgroundWorker>(
                REPEAT_HOURS,
                TimeUnit.HOURS,
                FLEX_HOURS,
                TimeUnit.HOURS,
            )
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context)
                .enqueueUniquePeriodicWork(WORK_NAME, ExistingPeriodicWorkPolicy.KEEP, request)
                .result.get()
        }

        /**
         * Cancels the work and deletes the staged records, the changes token and the buffer key.
         * Blocking: call off the main thread. A run already in flight is stopped (`isStopped`) and,
         * through the generation bump in `wipe`, cannot write anything back afterwards.
         */
        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME).result.get()
            HealthConnectBackgroundStore.wipe(context)
        }

        /** Blocking: call off the main thread. */
        fun isScheduled(context: Context): Boolean =
            WorkManager.getInstance(context).getWorkInfosForUniqueWork(WORK_NAME).get().any {
                it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.RUNNING || it.state == WorkInfo.State.BLOCKED
            }
    }

    override suspend fun doWork(): Result {
        val context = applicationContext
        if (HealthConnectClient.getSdkStatus(context) != HealthConnectClient.SDK_AVAILABLE) return Result.success()
        return try {
            val client = HealthConnectClient.getOrCreate(context)
            val granted = client.permissionController.getGrantedPermissions()
            if (HealthPermission.PERMISSION_READ_HEALTH_DATA_IN_BACKGROUND !in granted) return Result.success()
            val types = HealthConnectPlugin.STAGED_TYPES.filter { (_, type) -> HealthPermission.getReadPermission(type) in granted }
            if (types.isEmpty()) return Result.success()
            // Any disable / unpair / forget-recent after this point makes every commit below a no-op.
            val expectedGen = HealthConnectBackgroundStore.currentGeneration()
            val stopped = { isStopped }
            // A token covers a fixed set of types: a change in what is granted starts a new one.
            val scopeKey = types.keys.sorted().joinToString(",")
            val request = ChangesTokenRequest(recordTypes = types.values.toSet())
            val start = HealthConnectBackgroundStore.token(context, scopeKey)
            if (start == null) {
                // First run: the foreground catch-up already covers the past; watch from here on.
                val first = client.getChangesToken(request)
                HealthConnectBackgroundStore.appendAndSaveToken(context, expectedGen, scopeKey, JSONArray(), first, stopped)
                return Result.success()
            }
            var token: String = start
            var pages = 0
            while (pages < MAX_PAGES) {
                val page = client.getChanges(token)
                if (page.changesTokenExpired) {
                    val fresh = client.getChangesToken(request)
                    HealthConnectBackgroundStore.appendAndSaveToken(context, expectedGen, scopeKey, JSONArray(), fresh, stopped)
                    return Result.success()
                }
                val pageRecords = JSONArray()
                for (change in page.changes) {
                    if (change !is UpsertionChange) continue
                    val record = change.record
                    // Only the granted per-record types (a subset of STAGED_TYPES), whatever the page holds.
                    if (types.values.none { it.isInstance(record) }) continue
                    HealthConnectPlugin.encode(record)?.let { pageRecords.put(it) }
                }
                val next = page.nextChangesToken
                // Zero changes and the same position: nothing to write at all.
                if (pageRecords.length() > 0 || next != token) {
                    var outcome = HealthConnectBackgroundStore.appendAndSaveToken(
                        context, expectedGen, scopeKey, pageRecords, next, stopped,
                    )
                    if (outcome == HealthConnectBackgroundStore.Commit.FULL && !HealthConnectBackgroundStore.fitsEmpty(pageRecords)) {
                        // This page alone is over the bounds, so it could never be staged and would
                        // block the token for good. Move past it unstaged; the foreground catch-up
                        // window still reads its recent part. (Not reachable by count: a page holds
                        // at most 1000 changes; only by bytes, e.g. very long sleep stage lists.)
                        outcome = HealthConnectBackgroundStore.appendAndSaveToken(
                            context, expectedGen, scopeKey, JSONArray(), next, stopped,
                        )
                    }
                    // FULL: the token stays after the last committed page; the app empties the buffer
                    // on its next sync and the next run continues from there. ABORTED: wiped or stopped.
                    if (outcome != HealthConnectBackgroundStore.Commit.COMMITTED) break
                }
                token = next
                pages++
                if (!page.hasMore) break
            }
            Result.success()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            Result.success()
        }
    }
}

/**
 * The staged records (sealed) and the changes token, in `noBackupFilesDir/health_background/`.
 * One lock for the worker and the plugin (same process). The token is an opaque Health Connect
 * position, not health data; the records file is AES-256-GCM under an AndroidKeyStore key.
 *
 * `generation` (in memory, under `lock`) goes up on every `clearRecords` and `wipe`. A worker
 * run captures it before it reads anything and passes it to `appendAndSaveToken`, which writes
 * nothing (and never creates a key) once it has changed.
 */
internal object HealthConnectBackgroundStore {
    /** Most records waiting at once, and most bytes of their JSON. */
    const val MAX_RECORDS = 2000
    const val MAX_JSON_BYTES = 1024 * 1024

    private const val DIR = "health_background"
    private const val RECORDS_FILE = "records.sealed"
    private const val TOKEN_FILE = "changes.token"
    private const val KEY_ALIAS = "health_background_buffer.v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128
    private val AAD = "health_background.records.v1".toByteArray(Charsets.UTF_8)

    enum class Commit { COMMITTED, FULL, ABORTED }

    private val lock = Any()

    /** Guarded by `lock`. */
    private var generation = 0L

    private fun dir(context: Context): File = File(context.noBackupFilesDir, DIR).apply { mkdirs() }

    fun currentGeneration(): Long = synchronized(lock) { generation }

    fun token(context: Context, scopeKey: String): String? {
        synchronized(lock) {
            val file = File(dir(context), TOKEN_FILE)
            if (!file.exists()) return null
            val stored = try {
                JSONObject(file.readText(Charsets.UTF_8))
            } catch (_: Exception) {
                return null
            }
            if (stored.optString("scope") != scopeKey) return null
            return stored.optString("token").takeIf { it.isNotEmpty() }
        }
    }

    /** `true` if `records` alone fit an empty buffer. */
    fun fitsEmpty(records: JSONArray): Boolean =
        records.length() <= MAX_RECORDS && records.toString().toByteArray(Charsets.UTF_8).size <= MAX_JSON_BYTES

    /**
     * The only write path of the worker: adds `records` (may be empty) and moves the token to
     * `token`, both or neither, in one critical section.
     * - `ABORTED`: `clearRecords`/`wipe` ran since `expectedGen` was read, or the run was stopped.
     *   Nothing read, nothing written, no Keystore call.
     * - `FULL`: adding `records` would pass a bound. Nothing written; the token stays.
     * - `COMMITTED`: records sealed and written (if any), then the token.
     */
    fun appendAndSaveToken(
        context: Context,
        expectedGen: Long,
        scopeKey: String,
        records: JSONArray,
        token: String,
        stopped: () -> Boolean,
    ): Commit {
        synchronized(lock) {
            if (generation != expectedGen || stopped()) return Commit.ABORTED
            if (records.length() > 0) {
                val current = loadRecords(context)
                if (current.length() + records.length() > MAX_RECORDS) return Commit.FULL
                for (i in 0 until records.length()) current.put(records.get(i))
                val json = current.toString().toByteArray(Charsets.UTF_8)
                if (json.size > MAX_JSON_BYTES) return Commit.FULL
                writeAtomically(File(dir(context), RECORDS_FILE), seal(json))
            }
            val tokenJson = JSONObject().put("scope", scopeKey).put("token", token).toString().toByteArray(Charsets.UTF_8)
            writeAtomically(File(dir(context), TOKEN_FILE), tokenJson)
            return Commit.COMMITTED
        }
    }

    /** Returns the staged records and deletes them. */
    fun take(context: Context): JSONArray {
        synchronized(lock) {
            val records = loadRecords(context)
            File(dir(context), RECORDS_FILE).delete()
            return records
        }
    }

    /** Forget-recent: staged records deleted, and an in-flight run cannot write its batch back. */
    fun clearRecords(context: Context) {
        synchronized(lock) {
            generation++
            File(dir(context), RECORDS_FILE).delete()
        }
    }

    /** Records, token and the buffer key: nothing staged can be opened afterwards, nor come back. */
    fun wipe(context: Context) {
        synchronized(lock) {
            generation++
            dir(context).listFiles()?.forEach { it.delete() }
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (store.containsAlias(KEY_ALIAS)) store.deleteEntry(KEY_ALIAS)
        }
    }

    private fun loadRecords(context: Context): JSONArray {
        val file = File(dir(context), RECORDS_FILE)
        if (!file.exists()) return JSONArray()
        return try {
            JSONArray(String(unseal(file.readBytes()), Charsets.UTF_8))
        } catch (_: Exception) {
            // Sealed under a deleted key, or damaged (AEADBadTagException): unreadable, so gone.
            file.delete()
            JSONArray()
        }
    }

    private fun writeAtomically(target: File, bytes: ByteArray) {
        val tmp = File(target.parentFile, target.name + ".tmp")
        try {
            tmp.writeBytes(bytes)
        } catch (e: Exception) {
            tmp.delete()
            throw e
        }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IllegalStateException()
        }
    }

    /** The buffer key if it exists. Never creates one: reading must not mint a key. */
    private fun existingKey(): SecretKey? {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return store.getKey(KEY_ALIAS, null) as? SecretKey
    }

    /** Only for sealing. TEE-backed on purpose (see the file header), non-extractable. */
    private fun getOrCreateKey(): SecretKey {
        existingKey()?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .setUserAuthenticationRequired(false)
                .build(),
        )
        return generator.generateKey()
    }

    /** `iv || ciphertext+tag`. The Keystore picks the IV. */
    private fun seal(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        cipher.updateAAD(AAD)
        val iv: ByteArray? = cipher.iv
        if (iv == null || iv.size != IV_BYTES) throw IllegalStateException()
        return iv + cipher.doFinal(plain)
    }

    private fun unseal(sealed: ByteArray): ByteArray {
        if (sealed.size <= IV_BYTES + TAG_BITS / 8) throw AEADBadTagException()
        val key = existingKey() ?: throw AEADBadTagException()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))
        cipher.updateAAD(AAD)
        return cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES)
    }
}
