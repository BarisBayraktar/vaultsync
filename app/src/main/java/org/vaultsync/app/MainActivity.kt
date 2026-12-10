package org.vaultsync.app

import android.Manifest
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.vaultsync.app.auth.DropboxConfig
import org.vaultsync.app.auth.DropboxOAuth
import org.vaultsync.app.auth.DropboxSession
import org.vaultsync.app.auth.TokenStore
import org.vaultsync.app.crypto.EncryptedManifestCodec
import org.vaultsync.app.crypto.EncryptedVaultFormat
import org.vaultsync.app.crypto.EncryptedVaultManager
import org.vaultsync.app.crypto.PassphraseGenerator
import org.vaultsync.app.data.CrashLogStore
import org.vaultsync.app.data.PreferencesFreshnessStore
import org.vaultsync.app.data.SafLocalVault
import org.vaultsync.app.data.SyncStateStores
import org.vaultsync.app.provider.DropboxBackend
import org.vaultsync.app.provider.EncryptedRemoteBackend
import org.vaultsync.app.provider.ProviderKind
import org.vaultsync.app.provider.RemoteBackend
import org.vaultsync.app.sync.AutoSyncScheduler
import org.vaultsync.app.sync.DeletionPlan
import org.vaultsync.app.sync.SyncEngine
import org.vaultsync.app.sync.SyncErrorFormatter
import org.vaultsync.app.sync.SyncForegroundService
import org.vaultsync.app.sync.SyncNotifier
import org.vaultsync.app.sync.SyncProgress
import org.vaultsync.app.ui.VaultSyncTheme
import java.security.MessageDigest
import java.util.Base64

/**
 * Process-scoped coordinator so sync/recovery/OAuth/folder-browse jobs survive Activity rotation
 * and coordinate cleanly with WorkManager background auto-sync.
 */
object SyncCoordinator {
    enum class AutoSyncOutcome { SUCCESS, SKIPPED, RETRY }

    data class UiState(
        val status: String = "Ready",
        val busy: Boolean = false,
        val progressCompleted: Int = 0,
        val progressTotal: Int = 0,
        val connected: Boolean = false,
        val appKeyConfigured: Boolean = false,
        val usingCustomAppKey: Boolean = false,
        val recoveryCode: String? = null,
        val pendingDeletions: DeletionPlan? = null,
        val completedRuns: Int = 0,
        val browsingFolders: Boolean = false,
        val browsePath: String = "",
        val browsedFolders: List<String> = emptyList(),
        val browseError: String? = null,
        val hasCachedMasterKey: Boolean = false
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val syncMutex = Mutex()
    @Volatile
    private var activeSyncJob: Job? = null
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private val initLock = Any()
    @Volatile
    private var appContext: Context? = null
    @Volatile
    private var activeAppKey: String = ""
    @Volatile
    private lateinit var oauth: DropboxOAuth
    private lateinit var tokens: TokenStore
    @Volatile
    private lateinit var session: DropboxSession

    fun init(context: Context) {
        if (appContext != null) return
        synchronized(initLock) {
            if (appContext != null) return
            val ctx = context.applicationContext
            appContext = ctx
            CrashLogStore.install(ctx)
            SyncNotifier.ensureChannels(ctx)
            if (!_state.value.busy) {
                SyncForegroundService.stop(ctx)
                SyncNotifier.dismissProgress(ctx)
            }
            val cfg = ctx.getSharedPreferences(CONFIG_PREFS, Context.MODE_PRIVATE)
            val customKey = cfg.getString(CUSTOM_APP_KEY_PREF, null)?.trim().orEmpty()
            val effectiveKey = DropboxConfig.resolveAppKey(customKey, BuildConfig.DROPBOX_APP_KEY)
            activeAppKey = effectiveKey
            oauth = DropboxOAuth(effectiveKey)
            tokens = TokenStore(ctx)
            session = DropboxSession(oauth, tokens)
            _state.update {
                it.copy(
                    connected = session.isConnected(),
                    appKeyConfigured = effectiveKey.isNotBlank(),
                    usingCustomAppKey = customKey.isNotBlank(),
                    hasCachedMasterKey = hasKeystoreMasterKey()
                )
            }
        }
    }

    fun currentCustomAppKey(): String {
        val ctx = appContext ?: return ""
        return ctx.getSharedPreferences(CONFIG_PREFS, Context.MODE_PRIVATE)
            .getString(CUSTOM_APP_KEY_PREF, "")
            .orEmpty()
    }

    fun setCustomAppKey(rawKey: String) {
        val ctx = appContext ?: return
        if (_state.value.busy) return
        val trimmed = rawKey.trim()
        if (trimmed.isNotEmpty() && !DropboxConfig.isValidAppKeyFormat(trimmed)) {
            _state.update {
                it.copy(status = "Invalid Dropbox App Key format (use the public App Key, no spaces).")
            }
            return
        }
        val effectiveKey = DropboxConfig.resolveAppKey(trimmed, BuildConfig.DROPBOX_APP_KEY)
        val keyChanged = effectiveKey != activeAppKey
        val cfg = ctx.getSharedPreferences(CONFIG_PREFS, Context.MODE_PRIVATE)
        if (trimmed.isEmpty()) {
            cfg.edit().remove(CUSTOM_APP_KEY_PREF).apply()
        } else {
            cfg.edit().putString(CUSTOM_APP_KEY_PREF, trimmed).apply()
        }
        synchronized(initLock) {
            activeAppKey = effectiveKey
            oauth = DropboxOAuth(effectiveKey)
            session = DropboxSession(oauth, tokens)
        }
        if (keyChanged && session.isConnected()) {
            scope.launch {
                session.disconnect()
                clearCachedMasterKey()
                _state.update {
                    it.copy(
                        connected = false,
                        appKeyConfigured = effectiveKey.isNotBlank(),
                        usingCustomAppKey = trimmed.isNotBlank(),
                        hasCachedMasterKey = false,
                        status = "Dropbox App Key updated. Tap Connect Dropbox to sign in."
                    )
                }
            }
        } else {
            _state.update {
                it.copy(
                    connected = session.isConnected(),
                    appKeyConfigured = effectiveKey.isNotBlank(),
                    usingCustomAppKey = trimmed.isNotBlank(),
                    status = when {
                        trimmed.isNotBlank() -> "Custom Dropbox App Key saved."
                        effectiveKey.isNotBlank() -> "Using built-in Dropbox App Key."
                        else -> "Dropbox App Key cleared."
                    }
                )
            }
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
        val ctx = appContext
        scope.launch {
            session.disconnect()
            clearCachedMasterKey()
            if (ctx != null) {
                val cfg = ctx.getSharedPreferences(CONFIG_PREFS, Context.MODE_PRIVATE)
                cfg.edit().putBoolean(PREF_AUTOSYNC_ENABLED, false).apply()
                AutoSyncScheduler.apply(ctx, enabled = false, intervalMinutes = 30L, wifiOnly = false)
            }
            _state.update {
                it.copy(
                    connected = false,
                    pendingDeletions = null,
                    hasCachedMasterKey = false,
                    status = "Dropbox disconnected."
                )
            }
        }
    }

    fun clearCachedMasterKey() {
        runCatching { tokens.clear(CACHED_MASTER_KEY) }
        _state.update { it.copy(hasCachedMasterKey = false) }
    }

    private fun hasKeystoreMasterKey(): Boolean =
        runCatching { !tokens.get(CACHED_MASTER_KEY).isNullOrBlank() }.getOrDefault(false)

    private fun saveKeystoreMasterKey(master: ByteArray) {
        val encoded = Base64.getEncoder().encodeToString(master)
        tokens.put(CACHED_MASTER_KEY, encoded)
        _state.update { it.copy(hasCachedMasterKey = true) }
    }

    private fun loadKeystoreMasterKey(): ByteArray? {
        val encoded = runCatching { tokens.get(CACHED_MASTER_KEY) }.getOrNull() ?: return null
        val bytes = runCatching { Base64.getDecoder().decode(encoded) }.getOrNull() ?: return null
        return bytes.takeIf { it.size == 32 }
    }

    fun browseDropboxFolders(path: String = "") {
        val clean = runCatching { DropboxConfig.normalizeRemoteFolder(path) }.getOrDefault("")
        _state.update {
            it.copy(browsingFolders = true, browsePath = clean, browseError = null)
        }
        scope.launch {
            runCatching {
                val raw = DropboxBackend(
                    accessTokenProvider = { session.accessToken() },
                    root = "",
                    onUnauthorized = { session.invalidateAccessToken() }
                )
                raw.listFolders(clean)
            }.onSuccess { folders ->
                _state.update {
                    it.copy(
                        browsingFolders = false,
                        browsePath = clean,
                        browsedFolders = folders,
                        browseError = null
                    )
                }
            }.onFailure { err ->
                _state.update {
                    it.copy(
                        browsingFolders = false,
                        browseError = SyncErrorFormatter.format(err)
                    )
                }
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

    fun cancelSync() {
        val job = activeSyncJob ?: return
        _state.update { it.copy(status = "Cancelling sync…") }
        job.cancel()
    }

    private fun makeProgressReporter(
        ctx: Context,
        background: Boolean
    ): (SyncProgress) -> Unit {
        var lastNotifMs = 0L
        var lastPhase: SyncProgress.Phase? = null
        return { p ->
            val summary = p.summaryText()
            _state.update {
                it.copy(
                    status = summary,
                    progressCompleted = p.completed,
                    progressTotal = p.total
                )
            }
            val now = System.currentTimeMillis()
            val phaseChanged = p.phase != lastPhase
            val finishedPhase = p.total > 0 && p.completed >= p.total
            if (phaseChanged || finishedPhase || now - lastNotifMs >= 350L) {
                lastPhase = p.phase
                lastNotifMs = now
                SyncNotifier.showSyncing(
                    context = ctx,
                    background = background,
                    detail = summary,
                    completed = p.completed,
                    total = p.total
                )
            }
        }
    }

    fun syncNow(
        tree: Uri,
        encrypted: Boolean,
        remoteFolder: String,
        passphrase: CharArray,
        confirmPassphrase: CharArray?,
        rememberKeyForAutoSync: Boolean,
        approvedDeletions: DeletionPlan? = null,
        resetBaseline: Boolean = false
    ) {
        val ctx = appContext ?: return
        if (_state.value.busy) {
            passphrase.fill('\u0000')
            confirmPassphrase?.fill('\u0000')
            return
        }
        _state.update {
            it.copy(
                busy = true,
                progressCompleted = 0,
                progressTotal = 0,
                pendingDeletions = null,
                status = "Starting sync…"
            )
        }
        activeSyncJob = scope.launch {
            syncMutex.withLock {
                var master: ByteArray? = null
                var backend: RemoteBackend? = null
                try {
                    SyncForegroundService.start(ctx, detail = "Starting sync…")
                    SyncNotifier.showSyncing(ctx, background = false, detail = "Starting sync…")
                    val normalizedFolder = DropboxConfig.normalizeRemoteFolder(remoteFolder)
                    val raw = DropboxBackend(
                        accessTokenProvider = { session.accessToken() },
                        root = normalizedFolder,
                        onUnauthorized = { session.invalidateAccessToken() }
                    )
                    backend = if (encrypted) {
                        val ids = raw.list().map { it.id }.toSet()
                        val vaultExists = EncryptedManifestCodec.HEADER in ids
                        val key = if (passphrase.isEmpty() && vaultExists) {
                            loadKeystoreMasterKey()
                                ?: throw IllegalArgumentException(
                                    "Enter your encryption passphrase (at least 12 characters)."
                                )
                        } else {
                            require(passphrase.size >= 12) {
                                "Use an encryption passphrase of at least 12 characters"
                            }
                            if (vaultExists) {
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
                        }
                        master = key
                        if (rememberKeyForAutoSync) {
                            saveKeystoreMasterKey(key)
                        }
                        val freshness = PreferencesFreshnessStore(ctx, EncryptedVaultFormat.vaultId(key))
                        if (vaultExists && EncryptedVaultManager.completeInterruptedCreate(raw, key, freshness)) {
                            _state.update { it.copy(status = "Finished an interrupted vault setup. Syncing…") }
                        }
                        EncryptedRemoteBackend(raw, key, freshness)
                    } else {
                        raw
                    }
                    val stateKey = stateStoreKey(tree, encrypted, normalizedFolder)
                    if (resetBaseline) {
                        SyncStateStores.clear(ctx, stateKey)
                    }
                    val report = SyncEngine(
                        SafLocalVault(ctx, tree),
                        backend,
                        SyncStateStores.open(ctx, stateKey),
                        maxFileBytes = maxFileBytes(encrypted),
                        downloadConcurrency = 4
                    ).sync(
                        approvedDeletions = approvedDeletions,
                        onProgress = makeProgressReporter(ctx, background = false)
                    )

                    if (report.blocked) {
                        SyncNotifier.showBlockedDeletions(ctx, report.pendingDeletions.size)
                    } else {
                        SyncNotifier.showSuccess(ctx, report, background = false)
                    }

                    val tooLarge = if (report.skippedTooLarge.isEmpty()) {
                        ""
                    } else {
                        " ${report.skippedTooLarge.size} file(s) over ${maxFileBytes(encrypted) / (1024 * 1024)} MiB " +
                            "not synced: ${report.skippedTooLarge.take(3).joinToString()}" +
                            (if (report.skippedTooLarge.size > 3) "…" else "")
                    }
                    val unsupportedNote = if (report.skippedUnsupported.isEmpty()) {
                        ""
                    } else {
                        " ${report.skippedUnsupported.size} file(s) skipped (unsupported Android filename): " +
                            report.skippedUnsupported.take(3).joinToString() +
                            (if (report.skippedUnsupported.size > 3) "…" else "")
                    }
                    _state.update {
                        it.copy(
                            busy = false,
                            progressCompleted = 0,
                            progressTotal = 0,
                            pendingDeletions = report.pendingDeletions.takeIf { report.blocked },
                            completedRuns = it.completedRuns + 1,
                            status = if (report.blocked) {
                                "STOPPED: this sync would delete ${report.pendingDeletions.size} files " +
                                    "(local: ${report.localCount}, cloud: ${report.remoteCount}). " +
                                    "Review the list below." + tooLarge + unsupportedNote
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
                                        ) + tooLarge + unsupportedNote
                            }
                        )
                    }
                } catch (_: CancellationException) {
                    SyncNotifier.dismissProgress(ctx)
                    _state.update {
                        it.copy(
                            busy = false,
                            progressCompleted = 0,
                            progressTotal = 0,
                            status = "Sync cancelled."
                        )
                    }
                } catch (t: Throwable) {
                    CrashLogStore.record(ctx, "SYNC", t)
                    val readableError = SyncErrorFormatter.format(t)
                    SyncNotifier.showAttention(
                        ctx,
                        "VaultSync failed safely",
                        readableError
                    )
                    _state.update {
                        it.copy(
                            busy = false,
                            progressCompleted = 0,
                            progressTotal = 0,
                            connected = session.isConnected(),
                            completedRuns = it.completedRuns + 1,
                            status = "Sync failed safely: $readableError"
                        )
                    }
                } finally {
                    activeSyncJob = null
                    SyncForegroundService.stop(ctx)
                    SyncNotifier.dismissProgress(ctx)
                    passphrase.fill('\u0000')
                    confirmPassphrase?.fill('\u0000')
                    (backend as? AutoCloseable)?.close()
                    master?.fill(0)
                }
            }
        }
    }

    /**
     * Called by WorkManager [org.vaultsync.app.sync.AutoSyncWorker].
     */
    suspend fun runBackgroundAutoSync(context: Context): AutoSyncOutcome {
        init(context)
        val ctx = context.applicationContext
        val cfg = ctx.getSharedPreferences(CONFIG_PREFS, Context.MODE_PRIVATE)
        if (!cfg.getBoolean(PREF_AUTOSYNC_ENABLED, false)) return AutoSyncOutcome.SKIPPED
        val vaultUriStr = cfg.getString(PREF_VAULT_URI, null) ?: return AutoSyncOutcome.SKIPPED
        if (!session.isConnected()) return AutoSyncOutcome.SKIPPED
        if (activeAppKey.isBlank()) return AutoSyncOutcome.SKIPPED

        val tree = Uri.parse(vaultUriStr)
        val encrypted = cfg.getBoolean(PREF_ENCRYPTED, false)
        val folder = if (encrypted) {
            cfg.getString(PREF_REMOTE_FOLDER_ENCRYPTED, DropboxConfig.DEFAULT_ENCRYPTED_FOLDER)
                ?: DropboxConfig.DEFAULT_ENCRYPTED_FOLDER
        } else {
            cfg.getString(PREF_REMOTE_FOLDER_PLAIN, DropboxConfig.DEFAULT_PLAINTEXT_FOLDER)
                ?: DropboxConfig.DEFAULT_PLAINTEXT_FOLDER
        }
        val normalizedFolder = runCatching { DropboxConfig.normalizeRemoteFolder(folder) }
            .getOrDefault(if (encrypted) DropboxConfig.DEFAULT_ENCRYPTED_FOLDER else DropboxConfig.DEFAULT_PLAINTEXT_FOLDER)

        if (!syncMutex.tryLock()) return AutoSyncOutcome.SKIPPED
        var master: ByteArray? = null
        var backend: RemoteBackend? = null
        try {
            _state.update { it.copy(busy = true, status = "Auto-syncing…") }
            SyncNotifier.showSyncing(ctx, background = true)
            val raw = DropboxBackend(
                accessTokenProvider = { session.accessToken() },
                root = normalizedFolder,
                onUnauthorized = { session.invalidateAccessToken() }
            )
            backend = if (encrypted) {
                val cached = loadKeystoreMasterKey()
                if (cached == null) {
                    SyncNotifier.showAttention(
                        ctx,
                        "VaultSync auto-sync paused",
                        "Enable Keystore key caching or unlock in app to auto-sync encrypted vaults."
                    )
                    _state.update {
                        it.copy(
                            busy = false,
                            status = "Auto-sync skipped: encrypted vault is locked."
                        )
                    }
                    return AutoSyncOutcome.SKIPPED
                }
                master = cached
                val freshness = PreferencesFreshnessStore(ctx, EncryptedVaultFormat.vaultId(cached))
                EncryptedRemoteBackend(raw, cached, freshness)
            } else {
                raw
            }

            val stateKey = stateStoreKey(tree, encrypted, normalizedFolder)
            val report = SyncEngine(
                SafLocalVault(ctx, tree),
                backend,
                SyncStateStores.open(ctx, stateKey),
                maxFileBytes = maxFileBytes(encrypted),
                downloadConcurrency = 4
            ).sync(
                approvedDeletions = null,
                onProgress = makeProgressReporter(ctx, background = true)
            )

            if (report.blocked) {
                SyncNotifier.showBlockedDeletions(ctx, report.pendingDeletions.size)
                _state.update {
                    it.copy(
                        busy = false,
                        progressCompleted = 0,
                        progressTotal = 0,
                        pendingDeletions = report.pendingDeletions,
                        completedRuns = it.completedRuns + 1,
                        status = "Auto-sync STOPPED: ${report.pendingDeletions.size} deletions require review."
                    )
                }
            } else {
                SyncNotifier.showSuccess(ctx, report, background = true)
                val unsupportedNote = if (report.skippedUnsupported.isEmpty()) {
                    ""
                } else {
                    ", ${report.skippedUnsupported.size} skipped (unsupported filename)"
                }
                _state.update {
                    it.copy(
                        busy = false,
                        progressCompleted = 0,
                        progressTotal = 0,
                        completedRuns = it.completedRuns + 1,
                        status = "Auto-sync done: ↑${report.uploaded} ↓${report.downloaded}, " +
                            "conflicts ${report.conflicts.size}, " +
                            "deletions ${report.deletedLocal + report.deletedRemote}" + unsupportedNote
                    )
                }
            }
            return AutoSyncOutcome.SUCCESS
        } catch (ce: CancellationException) {
            SyncNotifier.dismissProgress(ctx)
            _state.update {
                it.copy(
                    busy = false,
                    progressCompleted = 0,
                    progressTotal = 0,
                    status = "Auto-sync cancelled."
                )
            }
            throw ce
        } catch (t: Throwable) {
            CrashLogStore.record(ctx, "AUTOSYNC", t)
            val readableError = SyncErrorFormatter.format(t)
            SyncNotifier.showAttention(
                ctx,
                "VaultSync auto-sync failed",
                "Will retry automatically: $readableError"
            )
            _state.update {
                it.copy(
                    busy = false,
                    progressCompleted = 0,
                    progressTotal = 0,
                    completedRuns = it.completedRuns + 1,
                    status = "Auto-sync failed safely: $readableError"
                )
            }
            return AutoSyncOutcome.RETRY
        } finally {
            SyncNotifier.dismissProgress(ctx)
            (backend as? AutoCloseable)?.close()
            master?.fill(0)
            syncMutex.unlock()
        }
    }

    fun recoverEncryptedVault(
        remoteFolder: String,
        recoveryInput: String,
        newPassphrase: CharArray
    ) {
        if (_state.value.busy) {
            newPassphrase.fill('\u0000')
            return
        }
        _state.update { it.copy(busy = true, status = "Rewrapping encrypted vault key…") }
        scope.launch {
            syncMutex.withLock {
                var master: ByteArray? = null
                try {
                    require(newPassphrase.size >= 12) {
                        "Use an encryption passphrase of at least 12 characters"
                    }
                    val normalizedFolder = DropboxConfig.normalizeRemoteFolder(remoteFolder)
                    val raw = DropboxBackend(
                        accessTokenProvider = { session.accessToken() },
                        root = normalizedFolder,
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
                    appContext?.let { CrashLogStore.record(it, "RECOVERY", t) }
                    _state.update {
                        it.copy(busy = false, status = "Recovery failed safely: ${t.message}")
                    }
                } finally {
                    newPassphrase.fill('\u0000')
                    master?.fill(0)
                }
            }
        }
    }

    /**
     * Backward-compatible state store key: preserves existing "$tree:$encrypted" key for default
     * folder names and scopes custom folders cleanly so switching folders never mixes baselines.
     */
    private fun stateStoreKey(tree: Uri, encrypted: Boolean, normalizedFolder: String): String {
        val defaultFolder = if (encrypted) {
            DropboxConfig.DEFAULT_ENCRYPTED_FOLDER
        } else {
            DropboxConfig.DEFAULT_PLAINTEXT_FOLDER
        }
        return if (normalizedFolder == defaultFolder) {
            "$tree:$encrypted"
        } else {
            "$tree:$encrypted:$normalizedFolder"
        }
    }

    private fun maxFileBytes(encrypted: Boolean): Long =
        minOf(
            DropboxBackend.MAX_SIMPLE_UPLOAD_BYTES.toLong(),
            Runtime.getRuntime().maxMemory() / if (encrypted) 8 else 5
        )

    private const val OAUTH_STATE_KEY = "oauth_state"
    private const val OAUTH_VERIFIER_KEY = "oauth_verifier"
    private const val CACHED_MASTER_KEY = "vse3_cached_master"
    const val CONFIG_PREFS = "config"
    const val CUSTOM_APP_KEY_PREF = "custom_dropbox_app_key"
    const val PREF_VAULT_URI = "vault_uri"
    const val PREF_ENCRYPTED = "encrypted"
    const val PREF_REMOTE_FOLDER_PLAIN = "remote_folder_plain"
    const val PREF_REMOTE_FOLDER_ENCRYPTED = "remote_folder_encrypted"
    const val PREF_AUTOSYNC_ENABLED = "autosync_enabled"
    const val PREF_AUTOSYNC_INTERVAL_MIN = "autosync_interval_min"
    const val PREF_AUTOSYNC_WIFI_ONLY = "autosync_wifi_only"
    const val PREF_REMEMBER_KEY_FOR_AUTOSYNC = "remember_key_for_autosync"
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        SyncCoordinator.init(applicationContext)
        val replayed = savedInstanceState != null ||
            (intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0
        if (!replayed) handleOAuth(intent)
        setContent {
            VaultSyncTheme {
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
    val cfg = remember {
        context.getSharedPreferences(SyncCoordinator.CONFIG_PREFS, Context.MODE_PRIVATE)
    }

    var vault by remember {
        mutableStateOf(cfg.getString(SyncCoordinator.PREF_VAULT_URI, null)?.let(Uri::parse))
    }
    var encrypted by remember { mutableStateOf(cfg.getBoolean(SyncCoordinator.PREF_ENCRYPTED, false)) }
    var plainRemoteFolder by remember {
        mutableStateOf(
            cfg.getString(
                SyncCoordinator.PREF_REMOTE_FOLDER_PLAIN,
                DropboxConfig.DEFAULT_PLAINTEXT_FOLDER
            ) ?: DropboxConfig.DEFAULT_PLAINTEXT_FOLDER
        )
    }
    var encryptedRemoteFolder by remember {
        mutableStateOf(
            cfg.getString(
                SyncCoordinator.PREF_REMOTE_FOLDER_ENCRYPTED,
                DropboxConfig.DEFAULT_ENCRYPTED_FOLDER
            ) ?: DropboxConfig.DEFAULT_ENCRYPTED_FOLDER
        )
    }
    val activeRemoteFolder = if (encrypted) encryptedRemoteFolder else plainRemoteFolder

    var pass by remember { mutableStateOf("") }
    var confirmPass by remember { mutableStateOf("") }
    var showPass by remember { mutableStateOf(false) }
    var recoveryInput by remember { mutableStateOf("") }

    var customAppKeyInput by remember { mutableStateOf(SyncCoordinator.currentCustomAppKey()) }
    var showAdvancedDropbox by remember { mutableStateOf(!ui.appKeyConfigured) }

    var selectedProvider by remember { mutableStateOf(ProviderKind.DROPBOX) }
    var providerMenuExpanded by remember { mutableStateOf(false) }

    var autoSyncEnabled by remember {
        mutableStateOf(cfg.getBoolean(SyncCoordinator.PREF_AUTOSYNC_ENABLED, false))
    }
    var autoSyncInterval by remember {
        mutableStateOf(cfg.getLong(SyncCoordinator.PREF_AUTOSYNC_INTERVAL_MIN, 30L))
    }
    var autoSyncWifiOnly by remember {
        mutableStateOf(cfg.getBoolean(SyncCoordinator.PREF_AUTOSYNC_WIFI_ONLY, false))
    }
    var rememberKeyForAutoSync by remember {
        mutableStateOf(cfg.getBoolean(SyncCoordinator.PREF_REMEMBER_KEY_FOR_AUTOSYNC, false))
    }
    var intervalMenuExpanded by remember { mutableStateOf(false) }
    var hasNotifPerm by remember { mutableStateOf(SyncNotifier.hasPermission(context)) }
    var showFolderDialog by remember { mutableStateOf(false) }
    var showCrashLog by remember { mutableStateOf(false) }
    var crashLogText by remember { mutableStateOf(CrashLogStore.read(context)) }

    LaunchedEffect(ui.completedRuns, showCrashLog) {
        crashLogText = CrashLogStore.read(context)
    }

    val notifPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasNotifPerm = granted || SyncNotifier.hasPermission(context)
    }

    LaunchedEffect(ui.completedRuns) {
        if (ui.pendingDeletions == null) {
            pass = ""
            confirmPass = ""
            showPass = false
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
        try {
            context.contentResolver.takePersistableUriPermission(uri, flags)
        } catch (_: SecurityException) {
            SyncCoordinator.reportStatus("This folder's provider does not allow lasting access. Choose another folder.")
            return@rememberLauncherForActivityResult
        }
        val previous = vault
        if (previous != null && previous != uri) {
            runCatching { context.contentResolver.releasePersistableUriPermission(previous, flags) }
        }
        cfg.edit().putString(SyncCoordinator.PREF_VAULT_URI, uri.toString()).apply()
        vault = uri
        if (SyncCoordinator.state.value.pendingDeletions != null) SyncCoordinator.dismissPendingDeletions()
    }

    fun updateRemoteFolder(newFolder: String) {
        val cleaned = runCatching { DropboxConfig.normalizeRemoteFolder(newFolder) }.getOrElse {
            SyncCoordinator.reportStatus("Invalid folder path: ${it.message}")
            return
        }
        if (encrypted) {
            encryptedRemoteFolder = cleaned
            cfg.edit().putString(SyncCoordinator.PREF_REMOTE_FOLDER_ENCRYPTED, cleaned).apply()
        } else {
            plainRemoteFolder = cleaned
            cfg.edit().putString(SyncCoordinator.PREF_REMOTE_FOLDER_PLAIN, cleaned).apply()
        }
        if (ui.pendingDeletions != null) SyncCoordinator.dismissPendingDeletions()
    }

    fun updateAutoSync(enabled: Boolean, interval: Long, wifiOnly: Boolean) {
        autoSyncEnabled = enabled
        autoSyncInterval = interval
        autoSyncWifiOnly = wifiOnly
        cfg.edit()
            .putBoolean(SyncCoordinator.PREF_AUTOSYNC_ENABLED, enabled)
            .putLong(SyncCoordinator.PREF_AUTOSYNC_INTERVAL_MIN, interval)
            .putBoolean(SyncCoordinator.PREF_AUTOSYNC_WIFI_ONLY, wifiOnly)
            .apply()
        AutoSyncScheduler.apply(context, enabled, interval, wifiOnly)
        if (enabled && !hasNotifPerm && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    fun triggerSync(approved: DeletionPlan?, resetBaseline: Boolean = false) {
        val tree = vault ?: return
        val chars = pass.toCharArray()
        val confirmChars = confirmPass.takeIf { it.isNotEmpty() }?.toCharArray()
        SyncCoordinator.syncNow(
            tree = tree,
            encrypted = encrypted,
            remoteFolder = activeRemoteFolder,
            passphrase = chars,
            confirmPassphrase = confirmChars,
            rememberKeyForAutoSync = rememberKeyForAutoSync,
            approvedDeletions = approved,
            resetBaseline = resetBaseline
        )
    }

    fun triggerRecovery() {
        if (recoveryInput.isBlank() || pass.length < 12) return
        val chars = pass.toCharArray()
        val code = recoveryInput.trim()
        pass = ""
        confirmPass = ""
        recoveryInput = ""
        SyncCoordinator.recoverEncryptedVault(activeRemoteFolder, code, chars)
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

    if (showFolderDialog) {
        AlertDialog(
            onDismissRequest = { showFolderDialog = false },
            title = { Text("Choose Dropbox folder") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = if (ui.browsePath.isEmpty()) "Current: / (root)" else "Current: /${ui.browsePath}",
                        style = MaterialTheme.typography.labelLarge
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (ui.browsePath.isNotEmpty()) {
                            OutlinedButton(
                                enabled = !ui.browsingFolders,
                                onClick = {
                                    val parent = ui.browsePath.substringBeforeLast('/', "")
                                    SyncCoordinator.browseDropboxFolders(parent)
                                }
                            ) {
                                Text("Up")
                            }
                        }
                        FilledTonalButton(
                            enabled = !ui.browsingFolders,
                            onClick = {
                                updateRemoteFolder(ui.browsePath)
                                showFolderDialog = false
                            }
                        ) {
                            Text("Use current folder")
                        }
                    }
                    if (ui.browsingFolders) {
                        Text("Loading folders…")
                    } else if (ui.browseError != null) {
                        Text("Error: ${ui.browseError}", color = MaterialTheme.colorScheme.error)
                    } else if (ui.browsedFolders.isEmpty()) {
                        Text(
                            "No subfolders found here. If your existing Dropbox folders (like 'Obsidian Vault') " +
                                "aren't listed, your Dropbox app is in App Folder mode (scoped to /Apps/<app>/). " +
                                "Use a Full Dropbox app key to browse root folders, or move your vault into /Apps/<app>/.",
                            style = MaterialTheme.typography.bodySmall
                        )
                    } else {
                        LazyColumn(modifier = Modifier.height(220.dp)) {
                            items(ui.browsedFolders) { folder ->
                                ListItem(
                                    headlineContent = { Text(folder.substringAfterLast('/')) },
                                    supportingContent = { Text("/$folder") },
                                    trailingContent = {
                                        TextButton(
                                            onClick = {
                                                updateRemoteFolder(folder)
                                                showFolderDialog = false
                                            }
                                        ) {
                                            Text("Select")
                                        }
                                    },
                                    modifier = Modifier.clickable {
                                        SyncCoordinator.browseDropboxFolders(folder)
                                    }
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showFolderDialog = false }) {
                    Text("Close")
                }
            }
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("VaultSync") },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface
                )
            )
        }
    ) { pad ->
        LazyColumn(
            modifier = Modifier
                .padding(pad)
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Text(
                    "Private, Google-free Obsidian vault sync",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            // Provider dropdown card
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text("Cloud provider", style = MaterialTheme.typography.titleSmall)
                        ExposedDropdownMenuBox(
                            expanded = providerMenuExpanded,
                            onExpandedChange = { providerMenuExpanded = !providerMenuExpanded }
                        ) {
                            OutlinedTextField(
                                value = "${selectedProvider.title} (${selectedProvider.status})",
                                onValueChange = {},
                                readOnly = true,
                                label = { Text("Provider") },
                                trailingIcon = {
                                    ExposedDropdownMenuDefaults.TrailingIcon(expanded = providerMenuExpanded)
                                },
                                modifier = Modifier
                                    .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                                    .fillMaxWidth()
                            )
                            ExposedDropdownMenu(
                                expanded = providerMenuExpanded,
                                onDismissRequest = { providerMenuExpanded = false }
                            ) {
                                ProviderKind.entries.forEach { provider ->
                                    DropdownMenuItem(
                                        text = { Text("${provider.title} — ${provider.status}") },
                                        onClick = {
                                            selectedProvider = provider
                                            providerMenuExpanded = false
                                        }
                                    )
                                }
                            }
                        }
                        if (selectedProvider != ProviderKind.DROPBOX) {
                            Text(
                                "${selectedProvider.title} is ${selectedProvider.status}. Switch back to Dropbox to sync today.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        } else {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    enabled = !ui.busy && ui.appKeyConfigured,
                                    onClick = connectDropbox
                                ) {
                                    Text(if (ui.connected) "Reconnect Dropbox" else "Connect Dropbox")
                                }
                                if (ui.connected) {
                                    OutlinedButton(
                                        enabled = !ui.busy,
                                        onClick = {
                                            autoSyncEnabled = false
                                            SyncCoordinator.disconnectDropbox()
                                        }
                                    ) {
                                        Text("Disconnect")
                                    }
                                }
                            }
                            Text(
                                text = when {
                                    !ui.appKeyConfigured ->
                                        "No built-in Dropbox App Key. Enter a public App Key below."
                                    ui.connected -> "Dropbox status: connected"
                                    else -> "Dropbox status: not connected"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            TextButton(onClick = { showAdvancedDropbox = !showAdvancedDropbox }) {
                                Text(
                                    if (showAdvancedDropbox) {
                                        "Hide advanced Dropbox settings"
                                    } else {
                                        "Advanced Dropbox settings"
                                    }
                                )
                            }
                            if (showAdvancedDropbox) {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedTextField(
                                        value = customAppKeyInput,
                                        onValueChange = { customAppKeyInput = it },
                                        label = { Text("Custom Dropbox App Key (public PKCE client ID)") },
                                        singleLine = true,
                                        modifier = Modifier.fillMaxWidth()
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        FilledTonalButton(
                                            enabled = !ui.busy,
                                            onClick = { SyncCoordinator.setCustomAppKey(customAppKeyInput) }
                                        ) {
                                            Text("Save App Key")
                                        }
                                        if (ui.usingCustomAppKey) {
                                            OutlinedButton(
                                                enabled = !ui.busy,
                                                onClick = {
                                                    customAppKeyInput = ""
                                                    SyncCoordinator.setCustomAppKey("")
                                                }
                                            ) {
                                                Text("Use built-in default")
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Local + Remote folders card
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text("Vault folders", style = MaterialTheme.typography.titleSmall)
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            FilledTonalButton(onClick = { picker.launch(null) }) {
                                Text(if (vault == null) "Choose local vault" else "Change local vault")
                            }
                            Text(
                                text = if (vault != null) "Selected via SAF" else "Not selected",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        HorizontalDivider()
                        OutlinedTextField(
                            value = activeRemoteFolder,
                            onValueChange = { updateRemoteFolder(it) },
                            label = {
                                Text(
                                    if (encrypted) {
                                        "Dropbox encrypted folder"
                                    } else {
                                        "Dropbox folder (e.g. Obsidian Vault)"
                                    }
                                )
                            },
                            supportingText = {
                                Text("Leave blank for Dropbox/App root, or browse existing folders below.")
                            },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                        FilledTonalButton(
                            enabled = ui.connected && !ui.busy,
                            onClick = {
                                showFolderDialog = true
                                SyncCoordinator.browseDropboxFolders("")
                            }
                        ) {
                            Text("Browse existing Dropbox folders")
                        }
                    }
                }
            }

            // Encryption card
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Encrypted Remote (VSE3)", style = MaterialTheme.typography.titleSmall)
                                Text(
                                    if (encrypted) {
                                        "Cloud files are encrypted (use VaultSync PC unpack tool to open on PC)."
                                    } else {
                                        "Off: plain Markdown files sync directly with Obsidian on PC via Dropbox."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Switch(
                                checked = encrypted,
                                onCheckedChange = {
                                    encrypted = it
                                    cfg.edit().putBoolean(SyncCoordinator.PREF_ENCRYPTED, it).apply()
                                    if (ui.pendingDeletions != null) SyncCoordinator.dismissPendingDeletions()
                                }
                            )
                        }
                        if (encrypted) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilledTonalButton(
                                    enabled = !ui.busy,
                                    onClick = {
                                        val generated = PassphraseGenerator.generate()
                                        pass = generated
                                        confirmPass = generated
                                        showPass = true
                                    }
                                ) {
                                    Text("Generate passphrase")
                                }
                                OutlinedButton(
                                    enabled = pass.isNotEmpty(),
                                    onClick = { showPass = !showPass }
                                ) {
                                    Text(if (showPass) "Hide" else "Show")
                                }
                                if (pass.isNotEmpty()) {
                                    OutlinedButton(
                                        onClick = { copySensitive("VaultSync passphrase", pass) }
                                    ) {
                                        Text("Copy")
                                    }
                                }
                            }
                            OutlinedTextField(
                                value = pass,
                                onValueChange = { pass = it },
                                label = {
                                    Text(
                                        if (ui.hasCachedMasterKey) {
                                            "Passphrase (optional — Keystore key cached)"
                                        } else {
                                            "Vault encryption passphrase"
                                        }
                                    )
                                },
                                visualTransformation = if (showPass) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = confirmPass,
                                onValueChange = { confirmPass = it },
                                label = { Text("Confirm passphrase (only for new encrypted vault)") },
                                visualTransformation = if (showPass) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("Cache vault key in Android Keystore", style = MaterialTheme.typography.bodyMedium)
                                    Text(
                                        "Allows background auto-sync without retyping passphrase.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Switch(
                                    checked = rememberKeyForAutoSync,
                                    onCheckedChange = { enabled ->
                                        rememberKeyForAutoSync = enabled
                                        cfg.edit().putBoolean(
                                            SyncCoordinator.PREF_REMEMBER_KEY_FOR_AUTOSYNC,
                                            enabled
                                        ).apply()
                                        if (!enabled) SyncCoordinator.clearCachedMasterKey()
                                    }
                                )
                            }
                            HorizontalDivider()
                            OutlinedTextField(
                                value = recoveryInput,
                                onValueChange = { recoveryInput = it },
                                label = { Text("Recovery code (only if recovering)") },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedButton(
                                enabled = !ui.busy && ui.connected && recoveryInput.isNotBlank() && pass.length >= 12,
                                onClick = ::triggerRecovery
                            ) {
                                Text("Recover / set new passphrase")
                            }
                        }
                    }
                }
            }

            // Auto-sync & Notifications card
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Auto-sync", style = MaterialTheme.typography.titleSmall)
                                Text(
                                    if (autoSyncEnabled) {
                                        "${AutoSyncScheduler.intervalLabel(autoSyncInterval)}" +
                                            if (autoSyncWifiOnly) " • Wi-Fi only" else " • Any network"
                                    } else {
                                        "Periodic background sync via WorkManager"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Switch(
                                checked = autoSyncEnabled,
                                enabled = vault != null && ui.connected,
                                onCheckedChange = { enabled ->
                                    updateAutoSync(enabled, autoSyncInterval, autoSyncWifiOnly)
                                }
                            )
                        }
                        if (autoSyncEnabled) {
                            ExposedDropdownMenuBox(
                                expanded = intervalMenuExpanded,
                                onExpandedChange = { intervalMenuExpanded = !intervalMenuExpanded }
                            ) {
                                OutlinedTextField(
                                    value = AutoSyncScheduler.intervalLabel(autoSyncInterval),
                                    onValueChange = {},
                                    readOnly = true,
                                    label = { Text("Sync interval") },
                                    trailingIcon = {
                                        ExposedDropdownMenuDefaults.TrailingIcon(expanded = intervalMenuExpanded)
                                    },
                                    modifier = Modifier
                                        .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                                        .fillMaxWidth()
                                )
                                ExposedDropdownMenu(
                                    expanded = intervalMenuExpanded,
                                    onDismissRequest = { intervalMenuExpanded = false }
                                ) {
                                    AutoSyncScheduler.INTERVAL_OPTIONS_MINUTES.forEach { mins ->
                                        DropdownMenuItem(
                                            text = { Text(AutoSyncScheduler.intervalLabel(mins)) },
                                            onClick = {
                                                intervalMenuExpanded = false
                                                updateAutoSync(true, mins, autoSyncWifiOnly)
                                            }
                                        )
                                    }
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text("Wi-Fi only (unmetered)", style = MaterialTheme.typography.bodyMedium)
                                Switch(
                                    checked = autoSyncWifiOnly,
                                    onCheckedChange = { wifi ->
                                        updateAutoSync(true, autoSyncInterval, wifi)
                                    }
                                )
                            }
                        }
                        if (!hasNotifPerm && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            OutlinedButton(
                                onClick = {
                                    notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                }
                            ) {
                                Text("Enable sync status notifications")
                            }
                        } else {
                            Text(
                                "Sync status notifications: enabled",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            // Primary Sync action card
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                enabled = !ui.busy &&
                                    selectedProvider == ProviderKind.DROPBOX &&
                                    vault != null &&
                                    ui.connected &&
                                    ui.appKeyConfigured,
                                onClick = { triggerSync(approved = null) },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(if (ui.busy) "Syncing…" else "Sync now")
                            }
                            if (ui.busy) {
                                OutlinedButton(onClick = { SyncCoordinator.cancelSync() }) {
                                    Text("Cancel")
                                }
                            }
                        }
                        if (ui.busy) {
                            if (ui.progressTotal > 0) {
                                LinearProgressIndicator(
                                    progress = {
                                        (ui.progressCompleted.toFloat() / ui.progressTotal.toFloat())
                                            .coerceIn(0f, 1f)
                                    },
                                    modifier = Modifier.fillMaxWidth()
                                )
                            } else {
                                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                            }
                        }
                        Text(ui.status, style = MaterialTheme.typography.bodyMedium)
                    }
                }
            }

            ui.pendingDeletions?.let { plan ->
                if (!ui.busy && vault != null) {
                    item {
                        ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(16.dp),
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
                                    "If you cleared or replaced the local folder and want to keep all " +
                                        "cloud files, tap \"Keep all & re-sync\" to reset the sync baseline " +
                                        "without deleting anything.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    "Otherwise, \"Delete ${plan.size} and sync\" deletes only the listed " +
                                        "files (if anything else would be deleted, sync stops again).",
                                    style = MaterialTheme.typography.bodySmall
                                )
                                Spacer(Modifier.height(4.dp))
                                FilledTonalButton(
                                    onClick = { triggerSync(approved = null, resetBaseline = true) },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text("Keep all & re-sync (reset baseline)")
                                }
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
                    ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Text(
                                "SAVE THIS RECOVERY CODE OFFLINE",
                                style = MaterialTheme.typography.titleSmall
                            )
                            Text(code)
                            Text(
                                "It can decrypt the encrypted vault. VaultSync does not upload it.",
                                style = MaterialTheme.typography.bodySmall
                            )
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

            // Local crash & error log card
            item {
                ElevatedCard(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Local crash log", style = MaterialTheme.typography.titleSmall)
                                Text(
                                    if (crashLogText.isBlank()) {
                                        "No crashes or errors recorded (stays on device)."
                                    } else {
                                        "${crashLogText.length} chars saved locally (tokens redacted)."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            TextButton(onClick = {
                                crashLogText = CrashLogStore.read(context)
                                showCrashLog = !showCrashLog
                            }) {
                                Text(if (showCrashLog) "Hide" else "View")
                            }
                        }
                        if (showCrashLog) {
                            if (crashLogText.isBlank()) {
                                Text("Log is empty.", style = MaterialTheme.typography.bodySmall)
                            } else {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    OutlinedButton(onClick = {
                                        copySensitive("VaultSync crash log", crashLogText)
                                    }) {
                                        Text("Copy log")
                                    }
                                    OutlinedButton(onClick = {
                                        CrashLogStore.clear(context)
                                        crashLogText = ""
                                    }) {
                                        Text("Clear")
                                    }
                                }
                                Text(
                                    text = crashLogText.takeLast(4000),
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
