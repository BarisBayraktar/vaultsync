package org.vaultsync.app

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.vaultsync.app.auth.DropboxOAuth
import org.vaultsync.app.auth.DropboxSession
import org.vaultsync.app.auth.TokenStore
import org.vaultsync.app.crypto.EncryptedManifestCodec
import org.vaultsync.app.crypto.EncryptedVaultFormat
import org.vaultsync.app.crypto.EncryptedVaultManager
import org.vaultsync.app.data.PreferencesFreshnessStore
import org.vaultsync.app.data.SafLocalVault
import org.vaultsync.app.data.SyncStateStores
import org.vaultsync.app.provider.DropboxBackend
import org.vaultsync.app.provider.EncryptedRemoteBackend
import org.vaultsync.app.provider.ProviderKind
import org.vaultsync.app.provider.RemoteBackend
import org.vaultsync.app.sync.DeletionPlan
import org.vaultsync.app.sync.SyncEngine
import java.security.MessageDigest

/**
 * Process-scoped coordinator so sync/recovery/OAuth jobs survive Activity rotation
 * and newly generated recovery codes are not lost on configuration changes.
 */
object SyncCoordinator {
    data class UiState(
        val status: String = "Ready",
        val busy: Boolean = false,
        val connected: Boolean = false,
        val recoveryCode: String? = null,
        /** Set when the deletion-wave guard stopped a sync: exactly what would be deleted. */
        val pendingDeletions: DeletionPlan? = null,
        /** Incremented whenever a sync finishes (success, block or failure). */
        val completedRuns: Int = 0
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private val initLock = Any()
    @Volatile
    private var appContext: Context? = null
    private lateinit var oauth: DropboxOAuth
    private lateinit var tokens: TokenStore
    private lateinit var session: DropboxSession

    fun init(context: Context) {
        if (appContext != null) return
        synchronized(initLock) {
            if (appContext != null) return
            val ctx = context.applicationContext
            appContext = ctx
            oauth = DropboxOAuth(BuildConfig.DROPBOX_APP_KEY)
            tokens = TokenStore(ctx)
            session = DropboxSession(oauth, tokens)
            _state.update { it.copy(connected = session.isConnected()) }
        }
    }

    fun beginOAuth(redirectUri: String): DropboxOAuth.Session {
        val x = oauth.begin(redirectUri)
        tokens.put(OAUTH_STATE_KEY, x.state)
        tokens.put(OAUTH_VERIFIER_KEY, x.verifier)
        _state.update { it.copy(status = "Waiting for Dropbox authorization…") }
        return x
    }

    fun handleOAuthCallback(uri: Uri, redirectUri: String) {
        if (uri.scheme != "vaultsync" || uri.host != "oauth" || uri.path != "/dropbox") return

        val oauthError = uri.getQueryParameter("error")
        if (!oauthError.isNullOrBlank()) {
            tokens.clear(OAUTH_STATE_KEY)
            tokens.clear(OAUTH_VERIFIER_KEY)
            _state.update { it.copy(status = "Dropbox authorization cancelled ($oauthError).") }
            return
        }

        val stateParam = uri.getQueryParameter("state")
        val code = uri.getQueryParameter("code")
        val expectedState = runCatching { tokens.get(OAUTH_STATE_KEY) }.getOrNull()
        val verifier = runCatching { tokens.get(OAUTH_VERIFIER_KEY) }.getOrNull()

        // Always consume pending PKCE material so stale state/verifier cannot be replayed.
        tokens.clear(OAUTH_STATE_KEY)
        tokens.clear(OAUTH_VERIFIER_KEY)

        val stateMatches = stateParam != null && expectedState != null &&
            MessageDigest.isEqual(
                stateParam.toByteArray(Charsets.UTF_8),
                expectedState.toByteArray(Charsets.UTF_8)
            )
        if (!stateMatches || code.isNullOrBlank() || verifier.isNullOrBlank()) {
            _state.update { it.copy(status = "Dropbox OAuth verification failed (state mismatch).") }
            return
        }

        _state.update { it.copy(busy = true, status = "Completing Dropbox sign-in…") }
        scope.launch {
            runCatching {
                val exchanged = oauth.exchange(code, verifier, redirectUri)
                val refresh = exchanged.refreshToken
                    ?: error("Dropbox did not issue an offline refresh token")
                tokens.put(DropboxSession.REFRESH_KEY, refresh)
                session.invalidateAccessToken()
            }.onSuccess {
                _state.update {
                    it.copy(busy = false, connected = true, status = "Dropbox connected.")
                }
            }.onFailure { err ->
                _state.update {
                    it.copy(
                        busy = false,
                        connected = session.isConnected(),
                        status = "Dropbox connection failed: ${err.message}"
                    )
                }
            }
        }
    }

    fun disconnectDropbox() {
        scope.launch {
            session.disconnect()
            _state.update {
                it.copy(
                    connected = false,
                    pendingDeletions = null,
                    status = "Dropbox disconnected."
                )
            }
        }
    }

    fun dismissRecoveryCode() {
        _state.update { it.copy(recoveryCode = null) }
    }

    fun dismissPendingDeletions() {
        _state.update { it.copy(pendingDeletions = null, status = "Bulk deletion not applied.") }
    }

    fun reportStatus(message: String) {
        _state.update { it.copy(status = message) }
    }

    fun syncNow(
        tree: Uri,
        encrypted: Boolean,
        passphrase: CharArray,
        confirmPassphrase: CharArray?,
        approvedDeletions: DeletionPlan? = null
    ) {
        val ctx = appContext ?: return
        if (_state.value.busy) {
            passphrase.fill('\u0000')
            confirmPassphrase?.fill('\u0000')
            return
        }
        _state.update {
            it.copy(busy = true, pendingDeletions = null, status = "Syncing…")
        }
        scope.launch {
            var master: ByteArray? = null
            var backend: RemoteBackend? = null
            try {
                val raw = DropboxBackend(
                    accessTokenProvider = { session.accessToken() },
                    root = if (encrypted) "VaultSyncEncrypted" else "VaultSync",
                    onUnauthorized = { session.invalidateAccessToken() }
                )
                backend = if (encrypted) {
                    require(passphrase.size >= 12) {
                        "Use an encryption passphrase of at least 12 characters"
                    }
                    val ids = raw.list().map { it.id }.toSet()
                    val vaultExists = EncryptedManifestCodec.HEADER in ids
                    val key = if (vaultExists) {
                        EncryptedVaultManager.unlock(raw, passphrase)
                    } else {
                        require(confirmPassphrase != null && confirmPassphrase.contentEquals(passphrase)) {
                            "No encrypted vault exists in Dropbox yet. To create one, type the same " +
                                "passphrase in \"Confirm passphrase\"."
                        }
                        val made = EncryptedVaultManager.create(raw, passphrase)
                        _state.update { it.copy(recoveryCode = made.recoveryCode) }
                        made.masterKey
                    }
                    master = key
                    val freshness = PreferencesFreshnessStore(ctx, EncryptedVaultFormat.vaultId(key))
                    if (vaultExists && EncryptedVaultManager.completeInterruptedCreate(raw, key, freshness)) {
                        _state.update { it.copy(status = "Finished an interrupted vault setup. Syncing…") }
                    }
                    EncryptedRemoteBackend(raw, key, freshness)
                } else {
                    raw
                }
                val report = SyncEngine(
                    SafLocalVault(ctx, tree),
                    backend,
                    SyncStateStores.open(ctx, "$tree:$encrypted"),
                    maxFileBytes = maxFileBytes(encrypted)
                ).sync(approvedDeletions = approvedDeletions)

                val tooLarge = if (report.skippedTooLarge.isEmpty()) {
                    ""
                } else {
                    " ${report.skippedTooLarge.size} file(s) over ${maxFileBytes(encrypted) / (1024 * 1024)} MiB " +
                        "not synced: ${report.skippedTooLarge.take(3).joinToString()}" +
                        (if (report.skippedTooLarge.size > 3) "…" else "")
                }
                _state.update {
                    it.copy(
                        busy = false,
                        pendingDeletions = report.pendingDeletions.takeIf { report.blocked },
                        completedRuns = it.completedRuns + 1,
                        status = if (report.blocked) {
                            "STOPPED: this sync would delete ${report.pendingDeletions.size} files. " +
                                "Review the list below." + tooLarge
                        } else {
                            "Done: ↑${report.uploaded} ↓${report.downloaded}, " +
                                "conflicts ${report.conflicts.size}, " +
                                "deletions ${report.deletedLocal + report.deletedRemote}" +
                                (
                                    if (report.deferred > 0) {
                                        ", ${report.deferred} skipped (edited during sync; sync again)"
                                    } else {
                                        ""
                                    }
                                    ) + tooLarge
                        }
                    )
                }
            } catch (t: Throwable) {
                _state.update {
                    it.copy(
                        busy = false,
                        connected = session.isConnected(),
                        completedRuns = it.completedRuns + 1,
                        status = "Sync failed safely: ${t.message}"
                    )
                }
            } finally {
                passphrase.fill('\u0000')
                confirmPassphrase?.fill('\u0000')
                (backend as? AutoCloseable)?.close()
                master?.fill(0)
            }
        }
    }

    fun recoverEncryptedVault(recoveryInput: String, newPassphrase: CharArray) {
        if (_state.value.busy) {
            newPassphrase.fill('\u0000')
            return
        }
        _state.update { it.copy(busy = true, status = "Rewrapping encrypted vault key…") }
        scope.launch {
            var master: ByteArray? = null
            try {
                require(newPassphrase.size >= 12) {
                    "Use an encryption passphrase of at least 12 characters"
                }
                val raw = DropboxBackend(
                    accessTokenProvider = { session.accessToken() },
                    root = "VaultSyncEncrypted",
                    onUnauthorized = { session.invalidateAccessToken() }
                )
                master = EncryptedVaultManager.recover(raw, recoveryInput.trim(), newPassphrase)
                _state.update {
                    it.copy(
                        busy = false,
                        status = "Recovery succeeded. The new passphrase can now unlock this vault."
                    )
                }
            } catch (t: Throwable) {
                _state.update {
                    it.copy(busy = false, status = "Recovery failed safely: ${t.message}")
                }
            } finally {
                newPassphrase.fill('\u0000')
                master?.fill(0)
            }
        }
    }

    /**
     * Largest file synced. Files are processed in memory (VSE3 encrypts each file as one AEAD
     * message), so the limit follows the heap: encrypted downloads hold ~5 copies at peak.
     */
    private fun maxFileBytes(encrypted: Boolean): Long =
        minOf(
            DropboxBackend.MAX_SIMPLE_UPLOAD_BYTES.toLong(),
            Runtime.getRuntime().maxMemory() / if (encrypted) 8 else 5
        )

    private const val OAUTH_STATE_KEY = "oauth_state"
    private const val OAUTH_VERIFIER_KEY = "oauth_verifier"
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        SyncCoordinator.init(applicationContext)
        // On rotation/process recreation or a launch from Recents the system re-delivers the
        // original callback intent; its single-use PKCE state is already consumed, so handling it
        // again would only replace a successful status with a spurious "state mismatch" error.
        val replayed = savedInstanceState != null ||
            (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0
        if (!replayed) handleOAuth(intent)
        setContent {
            MaterialTheme {
                VaultSyncApp(connectDropbox = ::startDropbox)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleOAuth(intent)
    }

    private fun startDropbox() {
        runCatching {
            val session = SyncCoordinator.beginOAuth(REDIRECT)
            startActivity(Intent(Intent.ACTION_VIEW, session.authorizeUri))
        }.onFailure {
            SyncCoordinator.handleOAuthCallback(
                Uri.parse("$REDIRECT?error=browser_unavailable"),
                REDIRECT
            )
        }
    }

    private fun handleOAuth(i: Intent?) {
        val u = i?.data ?: return
        i.data = null
        SyncCoordinator.handleOAuthCallback(u, REDIRECT)
    }

    companion object {
        const val REDIRECT = "vaultsync://oauth/dropbox"
    }
}

private const val MAX_LISTED_DELETIONS = 50

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultSyncApp(connectDropbox: () -> Unit) {
    val context = LocalContext.current
    val ui by SyncCoordinator.state.collectAsState()
    val cfg = remember { context.getSharedPreferences("config", Context.MODE_PRIVATE) }

    var vault by remember { mutableStateOf(cfg.getString("vault_uri", null)?.let(Uri::parse)) }
    var encrypted by remember { mutableStateOf(cfg.getBoolean("encrypted", false)) }
    var pass by remember { mutableStateOf("") }
    var confirmPass by remember { mutableStateOf("") }
    var recoveryInput by remember { mutableStateOf("") }

    // Passphrases stay in the fields only while a blocked sync awaits the user's deletion decision,
    // so confirming does not require typing them again.
    LaunchedEffect(ui.completedRuns) {
        if (ui.pendingDeletions == null) {
            pass = ""
            confirmPass = ""
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        try {
            context.contentResolver.takePersistableUriPermission(uri, flags)
        } catch (e: SecurityException) {
            SyncCoordinator.reportStatus("This folder's provider does not allow lasting access. Choose another folder.")
            return@rememberLauncherForActivityResult
        }
        val previous = vault
        if (previous != null && previous != uri) {
            runCatching { context.contentResolver.releasePersistableUriPermission(previous, flags) }
        }
        cfg.edit().putString("vault_uri", uri.toString()).apply()
        vault = uri
        if (SyncCoordinator.state.value.pendingDeletions != null) SyncCoordinator.dismissPendingDeletions()
    }

    fun triggerSync(approved: DeletionPlan?) {
        val tree = vault ?: return
        val chars = pass.toCharArray()
        val confirmChars = confirmPass.takeIf { it.isNotEmpty() }?.toCharArray()
        SyncCoordinator.syncNow(tree, encrypted, chars, confirmChars, approved)
    }

    fun triggerRecovery() {
        if (recoveryInput.isBlank() || pass.length < 12) return
        val chars = pass.toCharArray()
        val code = recoveryInput.trim()
        pass = ""
        recoveryInput = ""
        SyncCoordinator.recoverEncryptedVault(code, chars)
    }

    fun copySensitive(label: String, text: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
    }

    Scaffold(topBar = { TopAppBar(title = { Text("VaultSync") }) }) { pad ->
        LazyColumn(
            modifier = Modifier
                .padding(pad)
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Text(
                    "Private, Google-free Obsidian vault sync",
                    style = MaterialTheme.typography.titleMedium
                )
            }
            item {
                Button(onClick = { picker.launch(null) }) {
                    Text(if (vault == null) "Choose Obsidian vault" else "Change vault")
                }
                vault?.let { Text("Vault selected through Android SAF.") }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        enabled = !ui.busy && BuildConfig.DROPBOX_APP_KEY.isNotBlank(),
                        onClick = connectDropbox
                    ) {
                        Text(if (ui.connected) "Reconnect Dropbox" else "Connect Dropbox")
                    }
                    if (ui.connected) {
                        OutlinedButton(
                            enabled = !ui.busy,
                            onClick = { SyncCoordinator.disconnectDropbox() }
                        ) {
                            Text("Disconnect")
                        }
                    }
                }
                if (BuildConfig.DROPBOX_APP_KEY.isBlank()) {
                    Text("Build with DROPBOX_APP_KEY to enable Dropbox OAuth.")
                } else {
                    Text(if (ui.connected) "Dropbox status: connected" else "Dropbox status: not connected")
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Switch(
                        checked = encrypted,
                        onCheckedChange = {
                            encrypted = it
                            cfg.edit().putBoolean("encrypted", it).apply()
                            if (ui.pendingDeletions != null) SyncCoordinator.dismissPendingDeletions()
                        }
                    )
                    Text("Encrypted Remote (VSE3)")
                }
                if (encrypted) {
                    OutlinedTextField(
                        value = pass,
                        onValueChange = { pass = it },
                        label = { Text("Vault encryption passphrase") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = confirmPass,
                        onValueChange = { confirmPass = it },
                        label = { Text("Confirm passphrase (only when creating a new encrypted vault)") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = recoveryInput,
                        onValueChange = { recoveryInput = it },
                        label = { Text("Recovery code (only if recovering)") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true
                    )
                    Button(
                        enabled = !ui.busy && ui.connected && recoveryInput.isNotBlank() && pass.length >= 12,
                        onClick = ::triggerRecovery
                    ) {
                        Text("Recover / set new passphrase")
                    }
                }
            }
            item {
                Button(
                    enabled = !ui.busy && vault != null && ui.connected && BuildConfig.DROPBOX_APP_KEY.isNotBlank(),
                    onClick = { triggerSync(approved = null) }
                ) {
                    Text(if (ui.busy) "Syncing…" else "Sync now")
                }
                Text(ui.status)
            }
            ui.pendingDeletions?.let { plan ->
                if (!ui.busy && vault != null) {
                    item {
                        Card {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Text("Pending deletions", style = MaterialTheme.typography.titleSmall)
                                val lines = plan.local.map { "On this device: $it" } +
                                    plan.remote.map { "In Dropbox: $it" }
                                lines.take(MAX_LISTED_DELETIONS).forEach { Text(it) }
                                if (lines.size > MAX_LISTED_DELETIONS) {
                                    Text("…and ${lines.size - MAX_LISTED_DELETIONS} more")
                                }
                                Text(
                                    "Only these files will be deleted. If anything else would be " +
                                        "deleted by the time you confirm, sync stops again."
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(onClick = { SyncCoordinator.dismissPendingDeletions() }) {
                                        Text("Cancel")
                                    }
                                    Button(onClick = { triggerSync(approved = plan) }) {
                                        Text("Delete ${plan.size} and sync")
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ui.recoveryCode?.let { code ->
                item {
                    Card {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                "SAVE THIS RECOVERY CODE OFFLINE",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(code)
                            Text("It can decrypt the encrypted vault. VaultSync does not upload it.")
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { copySensitive("VaultSync recovery code", code) }) {
                                    Text("Copy")
                                }
                                Button(onClick = { SyncCoordinator.dismissRecoveryCode() }) {
                                    Text("I saved it (hide)")
                                }
                            }
                        }
                    }
                }
            }
            item {
                HorizontalDivider()
                Text("Providers", style = MaterialTheme.typography.titleMedium)
            }
            items(ProviderKind.entries) { p ->
                ListItem(
                    headlineContent = { Text(p.title) },
                    supportingContent = { Text(p.status) }
                )
            }
            item {
                Text("No analytics • No ads • No Firebase • No Google Play Services")
            }
        }
    }
}
