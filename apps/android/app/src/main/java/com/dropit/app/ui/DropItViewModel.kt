package com.dropit.app.ui

import android.app.Application
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.dropit.app.nativebridge.DropItNative
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

data class PeerItem(
    val alias: String,
    val host: String,
    val port: Int,
    val protocol: String,
    val fingerprint: String,
)

data class OfferFileItem(
    val fileId: String,
    val relativePath: String,
    val totalSize: Long,
)

data class IncomingOfferItem(
    val transferId: String,
    val senderName: String,
    val senderIp: String,
    val totalBytes: Long,
    val files: List<OfferFileItem>,
)

data class TransferItem(
    val key: String,
    val transferId: String,
    val fileName: String,
    val isUpload: Boolean,
    val state: String,
    val totalBytes: Long,
    val completedBytes: Long,
    val bytesPerSec: Double,
    val error: String?,
)

data class CompletedItem(
    val fileName: String,
    val savedPath: String,
    val totalBytes: Long,
    val sha256: String,
)

data class DropItUiState(
    val statusText: String = "Starting DropIT core...",
    val deviceName: String = Build.MODEL ?: "Android Phone",
    val fingerprint: String = "",
    val listenPort: Int = 53317,
    val chunkMiB: Int = 4,
    val maxConcurrency: Int = 2,
    val useTls: Boolean = true,
    val conflictPolicy: String = "rename",
    val darkTheme: Boolean = true,
    val peers: Map<String, PeerItem> = emptyMap(),
    val selectedPeer: PeerItem? = null,
    val manualTarget: String = "",
    val selectedUris: List<Uri> = emptyList(),
    val pendingOffers: List<IncomingOfferItem> = emptyList(),
    val activeTransfers: Map<String, TransferItem> = emptyMap(),
    val completedFiles: List<CompletedItem> = emptyList(),
)

class DropItViewModel(app: Application) : AndroidViewModel(app) {
    private val _state = MutableStateFlow(DropItUiState())
    val state: StateFlow<DropItUiState> = _state

    private var initialized = false

    fun startNodeIfNeeded() {
        if (initialized) return
        initialized = true

        viewModelScope.launch(Dispatchers.IO) {
            val ctx = getApplication<Application>()
            val dataDir = File(ctx.filesDir, "dropit").apply { mkdirs() }
            val dlDir = File(
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                "DropIT",
            ).apply {
                if (!exists()) mkdirs()
            }
            val safeDlDir = if (dlDir.canWrite()) dlDir else File(ctx.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "DropIT").apply { mkdirs() }

            val raw = DropItNative.initNode(
                dataDir.absolutePath,
                safeDlDir.absolutePath,
                _state.value.deviceName,
                53317,
                _state.value.useTls,
            )
            val json = runCatching { JSONObject(raw) }.getOrNull()
            if (json?.optBoolean("ok") == true) {
                val fp = json.optString("fingerprint")
                val port = json.optInt("port", 53317)
                _state.update {
                    it.copy(
                        statusText = "Ready on port $port (offline LAN)",
                        fingerprint = fp,
                        listenPort = port,
                    )
                }
            } else {
                _state.update {
                    it.copy(statusText = "Core error: ${json?.optString("error") ?: raw}")
                }
                return@launch
            }

            while (true) {
                val arrRaw = DropItNative.pollEventsJson()
                val arr = runCatching { JSONArray(arrRaw) }.getOrNull()
                if (arr != null && arr.length() > 0) {
                    applyEvents(arr)
                }
                delay(250)
            }
        }
    }

    private fun applyEvents(arr: JSONArray) {
        _state.update { current ->
            val peers = current.peers.toMutableMap()
            val offers = current.pendingOffers.toMutableList()
            val transfers = current.activeTransfers.toMutableMap()
            val completed = current.completedFiles.toMutableList()

            for (i in 0 until arr.length()) {
                val ev = arr.optJSONObject(i) ?: continue
                when (ev.optString("type")) {
                    "peer_discovered" -> {
                        val fp = ev.optString("fingerprint")
                        peers[fp] = PeerItem(
                            alias = ev.optString("alias"),
                            host = ev.optString("host"),
                            port = ev.optInt("port"),
                            protocol = ev.optString("protocol"),
                            fingerprint = fp,
                        )
                    }
                    "incoming_offer" -> {
                        val filesJson = ev.optJSONArray("files") ?: JSONArray()
                        val files = buildList {
                            for (j in 0 until filesJson.length()) {
                                val f = filesJson.optJSONObject(j) ?: continue
                                add(
                                    OfferFileItem(
                                        fileId = f.optString("fileId"),
                                        relativePath = f.optString("relativePath"),
                                        totalSize = f.optLong("totalSize"),
                                    ),
                                )
                            }
                        }
                        offers.add(
                            IncomingOfferItem(
                                transferId = ev.optString("transfer_id"),
                                senderName = ev.optString("sender_name"),
                                senderIp = ev.optString("sender_ip"),
                                totalBytes = ev.optLong("total_bytes"),
                                files = files,
                            ),
                        )
                    }
                    "transfer_progress" -> {
                        val tid = ev.optString("transfer_id")
                        val fid = ev.optString("file_id")
                        val isUpload = ev.optBoolean("is_upload")
                        val key = "${if (isUpload) "tx" else "rx"}:$tid:$fid"
                        transfers[key] = TransferItem(
                            key = key,
                            transferId = tid,
                            fileName = ev.optString("file_name"),
                            isUpload = isUpload,
                            state = ev.optString("state"),
                            totalBytes = ev.optLong("total_bytes"),
                            completedBytes = ev.optLong("completed_bytes"),
                            bytesPerSec = ev.optDouble("bytes_per_sec", 0.0),
                            error = if (ev.isNull("error")) null else ev.optString("error"),
                        )
                    }
                    "file_completed" -> {
                        val saved = ev.optString("saved_path")
                        completed.add(
                            0,
                            CompletedItem(
                                fileName = File(saved).name,
                                savedPath = saved,
                                totalBytes = ev.optLong("total_bytes"),
                                sha256 = ev.optString("sha256"),
                            ),
                        )
                    }
                }
            }

            current.copy(
                peers = peers,
                pendingOffers = offers,
                activeTransfers = transfers,
                completedFiles = completed,
            )
        }
    }

    fun rescan() {
        DropItNative.rescan()
        _state.update { it.copy(statusText = "Scanning local Wi-Fi/hotspot...") }
    }

    fun selectPeer(peer: PeerItem?) {
        _state.update { it.copy(selectedPeer = peer) }
    }

    fun updateManualTarget(value: String) {
        _state.update { it.copy(manualTarget = value) }
    }

    fun addSelectedUris(uris: List<Uri>) {
        _state.update { it.copy(selectedUris = it.selectedUris + uris) }
    }

    fun clearSelectedUris() {
        _state.update { it.copy(selectedUris = emptyList()) }
    }

    fun setConflictPolicy(policy: String) {
        _state.update { it.copy(conflictPolicy = policy) }
    }

    fun setChunkMiB(mib: Int) {
        _state.update { it.copy(chunkMiB = mib) }
    }

    fun toggleTheme() {
        _state.update { it.copy(darkTheme = !it.darkTheme) }
    }

    fun respondOffer(transferId: String, accept: Boolean) {
        val policy = _state.value.conflictPolicy
        DropItNative.respondOffer(transferId, accept, policy)
        _state.update { cur ->
            cur.copy(pendingOffers = cur.pendingOffers.filterNot { it.transferId == transferId })
        }
    }

    fun pause(transferId: String) = DropItNative.pauseTransfer(transferId)
    fun resume(transferId: String) = DropItNative.resumeTransfer(transferId)
    fun cancel(transferId: String) = DropItNative.cancelTransfer(transferId)

    fun sendSelectedFiles() {
        val snap = _state.value
        val peer = snap.selectedPeer
        val targetHost: String
        val targetPort: Int
        val targetName: String
        val protocol: String
        val expectedFp: String

        if (peer != null) {
            targetHost = peer.host
            targetPort = peer.port
            targetName = peer.alias
            protocol = peer.protocol
            expectedFp = peer.fingerprint
        } else if (snap.manualTarget.contains(":")) {
            val idx = snap.manualTarget.lastIndexOf(':')
            targetHost = snap.manualTarget.substring(0, idx).trim()
            targetPort = snap.manualTarget.substring(idx + 1).trim().toIntOrNull() ?: 53317
            targetName = snap.manualTarget.trim()
            protocol = if (snap.useTls) "https" else "http"
            expectedFp = ""
        } else {
            _state.update { it.copy(statusText = "Select a nearby device or enter IP:Port first.") }
            return
        }

        if (snap.selectedUris.isEmpty()) {
            _state.update { it.copy(statusText = "Pick at least one file first.") }
            return
        }

        viewModelScope.launch(Dispatchers.IO) {
            _state.update { it.copy(statusText = "Staging selected files...") }
            val ctx = getApplication<Application>()
            val stageDir = File(ctx.cacheDir, "outgoing/${UUID.randomUUID()}").apply { mkdirs() }
            val stagedPaths = JSONArray()

            for (uri in snap.selectedUris) {
                val fileName = resolveDisplayName(uri) ?: "file_${System.currentTimeMillis()}"
                val outFile = File(stageDir, fileName)
                ctx.contentResolver.openInputStream(uri)?.use { input ->
                    outFile.outputStream().use { output -> input.copyTo(output, bufferSize = 512 * 1024) }
                }
                if (outFile.exists()) {
                    stagedPaths.put(outFile.absolutePath)
                }
            }

            val res = DropItNative.sendFiles(
                "",
                targetHost,
                targetPort,
                targetName,
                protocol,
                expectedFp,
                stagedPaths.toString(),
                snap.chunkMiB.toLong() * 1024L * 1024L,
                snap.maxConcurrency,
            )
            val json = runCatching { JSONObject(res) }.getOrNull()
            if (json?.optBoolean("ok") == true) {
                _state.update {
                    it.copy(
                        selectedUris = emptyList(),
                        statusText = "Sending to $targetName...",
                    )
                }
            } else {
                _state.update {
                    it.copy(statusText = "Send failed: ${json?.optString("error") ?: res}")
                }
            }
        }
    }

    private fun resolveDisplayName(uri: Uri): String? {
        val resolver = getApplication<Application>().contentResolver
        return resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    }

    override fun onCleared() {
        DropItNative.shutdown()
        super.onCleared()
    }
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = arrayOf("B", "KiB", "MiB", "GiB", "TiB")
    var value = bytes.toDouble()
    var idx = 0
    while (value >= 1024.0 && idx < units.lastIndex) {
        value /= 1024.0
        idx++
    }
    return String.format("%.2f %s", value, units[idx])
}
