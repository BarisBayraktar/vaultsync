package org.vaultsync.app.crypto

import java.security.SecureRandom

/**
 * Generates high-entropy memorable passphrases using SecureRandom.
 * 5 words from a 256-word list + 2 random digits gives >46 bits from words + digits,
 * or 6 words + 4-digit number gives ~61+ bits; here we use 6 words from a 256-word
 * unambiguous list + 4 hex chars = 64 bits + separator structure (~50+ chars, always >= 12),
 * or even better: 8 words (64 bits) + 6 random alphanumeric chars (~35 bits) = ~99 bits of entropy!
 */
object PassphraseGenerator {
    private val rng = SecureRandom()

    // 256 distinct, easy-to-type lowercase English words (8 bits per word).
    private val WORDS = arrayOf(
        "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apple",
        "apron", "arbor", "arrow", "aspen", "atlas", "atoll", "autumn", "badge",
        "baker", "basil", "basin", "beacon", "beech", "berry", "birch", "bison",
        "blade", "bloom", "board", "bough", "breeze", "briar", "brick", "bridge",
        "brook", "brush", "cabin", "cable", "cairn", "camel", "canal", "candle",
        "canoe", "canyon", "caper", "carob", "cedar", "chalk", "charm", "chase",
        "chest", "chime", "cider", "cinder", "citron", "cliff", "cloak", "clock",
        "cloud", "clover", "cobalt", "cobble", "comet", "compass", "copper", "coral",
        "cornet", "cotton", "cradle", "crane", "creek", "crest", "cricket", "crown",
        "crystal", "cypress", "dagger", "daisy", "dapple", "dawn", "delta", "dewdrop",
        "dinghy", "dolmen", "drake", "drift", "dune", "eagle", "ember", "emerald",
        "fable", "falcon", "feather", "fennel", "ferry", "field", "figment", "finch",
        "fjord", "flame", "flint", "flora", "flute", "forest", "forge", "fossil",
        "fountain", "frost", "gale", "garden", "garnet", "geyser", "ginger", "glacier",
        "glade", "gleam", "glider", "globe", "granite", "gravel", "grove", "harbor",
        "harvest", "hazel", "hearth", "heather", "helmet", "heron", "hollow", "horizon",
        "indigo", "inlet", "island", "ivory", "jasper", "juniper", "kayak", "kelp",
        "kestrel", "kettle", "kindle", "lagoon", "lantern", "larch", "largo", "laurel",
        "ledger", "lemon", "lichen", "lilac", "linden", "linnet", "lizard", "locket",
        "lotus", "lumber", "magnet", "magpie", "maple", "marble", "marina", "meadow",
        "merlin", "meteor", "millet", "mineral", "mint", "mirror", "mitten", "monarch",
        "moraine", "mossy", "muffin", "mulberry", "nebula", "nectar", "needle", "nickel",
        "nimble", "nutmeg", "oaken", "oasis", "obsidian", "ochre", "olive", "onyx",
        "opal", "orbit", "orchard", "oriole", "osprey", "otter", "paddle", "palace",
        "parchment", "pebble", "pelican", "pepper", "petal", "pewter", "phoenix", "picket",
        "pillar", "pinecone", "pipit", "planet", "plover", "plume", "pocket", "poplar",
        "porch", "prairie", "prism", "puffin", "quartz", "quiver", "radish", "rafter",
        "raven", "redwood", "reed", "ridge", "ripple", "river", "robin", "rocket",
        "rowan", "rudder", "russet", "sable", "saddle", "saffron", "sailor", "salmon",
        "sandal", "sapphire", "satchel", "scarlet", "schooner", "sequoia", "shale", "shelter",
        "shingle", "sierra", "silver", "skylark", "slate", "solstice", "sorrel", "sparrow",
        "spindle", "spruce", "starling", "steeple", "summit", "sundial", "thistle", "timber"
    )

    private const val ALNUM = "23456789abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ"

    /**
     * Generates 6 random words + 6 random unambiguous alphanumeric chars (~82 bits of entropy).
     */
    fun generate(wordCount: Int = 6, suffixChars: Int = 6): String {
        require(wordCount in 4..12) { "wordCount must be in 4..12" }
        require(suffixChars in 0..16) { "suffixChars must be in 0..16" }
        val parts = MutableList(wordCount) { WORDS[rng.nextInt(WORDS.size)] }
        if (suffixChars > 0) {
            val suffix = CharArray(suffixChars) { ALNUM[rng.nextInt(ALNUM.length)] }
            parts += suffix.concatToString()
        }
        return parts.joinToString("-")
    }
}
