package org.vaultsync.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.vaultsync.app.data.JournalSyncStateStore
import org.vaultsync.app.data.SyncStateStores
import org.vaultsync.app.sync.SyncEntry
import java.io.File

class StateStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun entry(p: String, n: Int) = SyncEntry(p, "l$n", "r$n", "rev$n", n.toLong(), 1000L + n)

    @Test
    fun putRemoveSurviveReopen() {
        val dir = tmp.newFolder("s")
        JournalSyncStateStore(dir).apply {
            put(entry("a.md", 1))
            put(entry("b.md", 2))
            put(entry("a.md", 3))
            remove("b.md")
            put(SyncEntry("c.md", null, "r", "rev", null, null))
        }
        val reopened = JournalSyncStateStore(dir).all()
        assertEquals(mapOf("a.md" to entry("a.md", 3), "c.md" to SyncEntry("c.md", null, "r", "rev", null, null)), reopened)
    }

    @Test
    fun tornFinalJournalLineIsDroppedAndLaterAppendsStayReadable() {
        val dir = tmp.newFolder("s")
        JournalSyncStateStore(dir).apply {
            put(entry("a.md", 1))
            put(entry("b.md", 2))
        }
        File(dir, "journal.log").appendText("{\"op\":\"put\",\"path\":\"c.md\",\"loc")
        JournalSyncStateStore(dir).apply {
            assertEquals(setOf("a.md", "b.md"), all().keys)
            put(entry("d.md", 4))
        }
        assertEquals(setOf("a.md", "b.md", "d.md"), JournalSyncStateStore(dir).all().keys)
    }

    @Test
    fun corruptionBeforeTheLastLineFailsClosed() {
        val dir = tmp.newFolder("s")
        JournalSyncStateStore(dir).put(entry("a.md", 1))
        File(dir, "journal.log").writeText("garbage\n{\"op\":\"del\",\"path\":\"a.md\"}\n")
        assertThrows(IllegalStateException::class.java) { JournalSyncStateStore(dir).all() }
    }

    @Test
    fun manyUpdatesCompactAndStayCorrect() {
        val dir = tmp.newFolder("s")
        val store = JournalSyncStateStore(dir)
        repeat(5000) { store.put(entry("f${it % 300}.md", it)) }
        assertTrue(File(dir, "journal.log").length() < 2000L * 200)
        val all = JournalSyncStateStore(dir).all()
        assertEquals(300, all.size)
        assertEquals(entry("f199.md", 4999), all["f199.md"]) // 4999 % 300 == 199
        assertEquals(entry("f299.md", 4799), all["f299.md"])
    }

    @Test
    fun legacyPreferencesStateParses() {
        val legacy = """{"a.md":{"local":"l","remote":"","rev":"r1"},"b.md":{"local":"","remote":"h","rev":""}}"""
        val parsed = SyncStateStores.parseLegacy(legacy).associateBy { it.path }
        assertEquals(SyncEntry("a.md", "l", null, "r1"), parsed["a.md"])
        assertEquals(SyncEntry("b.md", null, "h", null), parsed["b.md"])
    }
}
