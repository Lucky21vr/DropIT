package com.dropit.app.nativebridge

/**
 * JNI wrapper around the shared Rust `dropit_ffi` library.
 * Uses JSON polling (`pollEventsJson`) for safe, crash-free Android UI updates.
 */
object DropItNative {
    init {
        System.loadLibrary("dropit_ffi")
    }

    external fun initNode(
        dataDir: String,
        downloadDir: String,
        deviceName: String,
        port: Int,
        useTls: Boolean,
    ): String

    external fun pollEventsJson(): String

    external fun rescan()

    external fun respondOffer(
        transferId: String,
        accept: Boolean,
        conflictPolicy: String,
    ): Boolean

    external fun sendFiles(
        transferId: String,
        host: String,
        port: Int,
        targetName: String,
        protocol: String,
        expectedFingerprint: String,
        pathsJson: String,
        chunkSizeBytes: Long,
        maxConcurrency: Int,
    ): String

    external fun pauseTransfer(transferId: String)

    external fun resumeTransfer(transferId: String)

    external fun cancelTransfer(transferId: String)

    external fun shutdown()
}
