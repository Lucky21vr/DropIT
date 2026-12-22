package com.dropit.app

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Send
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.SwapVert
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.dropit.app.service.DropItService
import com.dropit.app.ui.DropItViewModel
import com.dropit.app.ui.formatBytes
import com.dropit.app.ui.theme.DropItTheme

class MainActivity : ComponentActivity() {
    private val vm: DropItViewModel by viewModels()

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        startDropItService()
        vm.startNodeIfNeeded()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val perms = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                add(Manifest.permission.POST_NOTIFICATIONS)
                add(Manifest.permission.NEARBY_WIFI_DEVICES)
            }
        }
        if (perms.isNotEmpty()) {
            permissionLauncher.launch(perms.toTypedArray())
        } else {
            startDropItService()
            vm.startNodeIfNeeded()
        }

        setContent {
            val state by vm.state.collectAsState()
            DropItTheme(darkTheme = state.darkTheme) {
                DropItMainScreen(vm = vm)
            }
        }
    }

    private fun startDropItService() {
        val intent = Intent(this, DropItService::class.java)
        ContextCompat.startForegroundService(this, intent)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DropItMainScreen(vm: DropItViewModel) {
    val state by vm.state.collectAsState()
    var tab by remember { mutableIntStateOf(0) }

    val filePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris ->
        if (uris.isNotEmpty()) {
            vm.addSelectedUris(uris)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("DropIT") },
                actions = {
                    IconButton(onClick = { vm.rescan() }) {
                        Icon(Icons.Default.Refresh, contentDescription = "Rescan LAN")
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = tab == 0,
                    onClick = { tab = 0 },
                    icon = { Icon(Icons.Default.Home, null) },
                    label = { Text("Home") },
                )
                NavigationBarItem(
                    selected = tab == 1,
                    onClick = { tab = 1 },
                    icon = { Icon(Icons.Default.Send, null) },
                    label = { Text("Send") },
                )
                NavigationBarItem(
                    selected = tab == 2,
                    onClick = { tab = 2 },
                    icon = { Icon(Icons.Default.Download, null) },
                    label = { Text(if (state.pendingOffers.isEmpty()) "Receive" else "Receive (${state.pendingOffers.size})") },
                )
                NavigationBarItem(
                    selected = tab == 3,
                    onClick = { tab = 3 },
                    icon = { Icon(Icons.Default.SwapVert, null) },
                    label = { Text("Transfers") },
                )
                NavigationBarItem(
                    selected = tab == 4,
                    onClick = { tab = 4 },
                    icon = { Icon(Icons.Default.Settings, null) },
                    label = { Text("Settings") },
                )
            }
        },
    ) { pad ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(pad)
                .padding(16.dp),
        ) {
            Text(state.statusText, style = MaterialTheme.typography.bodySmall)
            if (state.fingerprint.length >= 12) {
                Text(
                    "Device: ${state.deviceName}  •  FP: ${state.fingerprint.take(12)}",
                    style = MaterialTheme.typography.labelSmall,
                )
            }
            Spacer(Modifier.height(12.dp))

            when (tab) {
                0 -> {
                    Text("Nearby Devices", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    if (state.peers.isEmpty()) {
                        Text("No peers found yet. Connect both devices to the same Wi-Fi or hotspot.")
                    } else {
                        LazyColumn(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(state.peers.values.toList(), key = { it.fingerprint }) { peer ->
                                Card(modifier = Modifier.fillMaxWidth()) {
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(12.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Column {
                                            Text(peer.alias, style = MaterialTheme.typography.titleSmall)
                                            Text(
                                                "${peer.host}:${peer.port} (${peer.protocol})",
                                                style = MaterialTheme.typography.bodySmall,
                                            )
                                        }
                                        Button(onClick = {
                                            vm.selectPeer(peer)
                                            tab = 1
                                        }) {
                                            Text("Select")
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = state.manualTarget,
                        onValueChange = { vm.updateManualTarget(it) },
                        label = { Text("Manual IP:Port (e.g. 192.168.1.42:53317)") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                    )
                }

                1 -> {
                    Text("Send Files", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    val target = state.selectedPeer?.let { "${it.alias} (${it.host}:${it.port})" }
                        ?: state.manualTarget.ifBlank { "None selected" }
                    Text("Destination: $target")
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { filePicker.launch(arrayOf("*/*")) }) {
                            Text("Pick Files")
                        }
                        OutlinedButton(onClick = { vm.clearSelectedUris() }) {
                            Text("Clear (${state.selectedUris.size})")
                        }
                    }
                    Spacer(Modifier.height(16.dp))
                    Button(
                        onClick = {
                            vm.sendSelectedFiles()
                            tab = 3
                        },
                        enabled = state.selectedUris.isNotEmpty(),
                    ) {
                        Text("Send Now")
                    }
                }

                2 -> {
                    Text("Incoming Requests", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf("rename", "skip", "replace").forEach { pol ->
                            FilterChip(
                                selected = state.conflictPolicy == pol,
                                onClick = { vm.setConflictPolicy(pol) },
                                label = { Text(pol.replaceFirstChar { it.uppercase() }) },
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    if (state.pendingOffers.isEmpty()) {
                        Text("Waiting for incoming transfers...")
                    } else {
                        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            items(state.pendingOffers, key = { it.transferId }) { offer ->
                                Card(modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(12.dp)) {
                                        Text(
                                            "From ${offer.senderName} (${offer.senderIp})",
                                            style = MaterialTheme.typography.titleSmall,
                                        )
                                        Text("${offer.files.size} file(s) — ${formatBytes(offer.totalBytes)}")
                                        offer.files.forEach { f ->
                                            Text("• ${f.relativePath} (${formatBytes(f.totalSize)})", style = MaterialTheme.typography.bodySmall)
                                        }
                                        Spacer(Modifier.height(8.dp))
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            Button(onClick = { vm.respondOffer(offer.transferId, true) }) {
                                                Text("Accept")
                                            }
                                            OutlinedButton(onClick = { vm.respondOffer(offer.transferId, false) }) {
                                                Text("Decline")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                3 -> {
                    Text("Active Transfers", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(8.dp))
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        items(state.activeTransfers.values.toList(), key = { it.key }) { tr ->
                            val progress = if (tr.totalBytes > 0) {
                                (tr.completedBytes.toFloat() / tr.totalBytes.toFloat()).coerceIn(0f, 1f)
                            } else 0f
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(12.dp)) {
                                    Text("${if (tr.isUpload) "↑" else "↓"} ${tr.fileName}", style = MaterialTheme.typography.titleSmall)
                                    LinearProgressIndicator(
                                        progress = { progress },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 6.dp),
                                    )
                                    Text(
                                        "${formatBytes(tr.completedBytes)} / ${formatBytes(tr.totalBytes)}  •  ${tr.state}",
                                        style = MaterialTheme.typography.bodySmall,
                                    )
                                    if (tr.isUpload) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            OutlinedButton(onClick = { vm.pause(tr.transferId) }) { Text("Pause") }
                                            OutlinedButton(onClick = { vm.resume(tr.transferId) }) { Text("Resume") }
                                            OutlinedButton(onClick = { vm.cancel(tr.transferId) }) { Text("Cancel") }
                                        }
                                    }
                                    tr.error?.let { err ->
                                        Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                                    }
                                }
                            }
                        }
                        if (state.completedFiles.isNotEmpty()) {
                            item {
                                Spacer(Modifier.height(12.dp))
                                Text("Recently Received", style = MaterialTheme.typography.titleMedium)
                            }
                            items(state.completedFiles) { done ->
                                Card(modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(12.dp)) {
                                        Text(done.fileName, style = MaterialTheme.typography.titleSmall)
                                        Text(formatBytes(done.totalBytes), style = MaterialTheme.typography.bodySmall)
                                        Text("Saved: ${done.savedPath}", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                            }
                        }
                    }
                }

                4 -> {
                    Text("Settings", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(12.dp))
                    Text("Chunk size")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(1, 4, 8, 16).forEach { mib ->
                            FilterChip(
                                selected = state.chunkMiB == mib,
                                onClick = { vm.setChunkMiB(mib) },
                                label = { Text("$mib MiB") },
                            )
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Dark mode")
                        Switch(checked = state.darkTheme, onCheckedChange = { vm.toggleTheme() })
                    }
                }
            }
        }
    }
}
