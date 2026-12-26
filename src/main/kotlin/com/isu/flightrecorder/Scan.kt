package com.isu.flightrecorder

/**
 * Line index built once per text. Newline offsets are collected in one linear pass,
 * and a line lookup is a binary search, so many lookups stay O(n + k log n) overall.
 */
class LineIndex(text: String) {
    private val starts: IntArray

    init {
        var count = 1
        for (c in text) if (c == '\n') count++
        val arr = IntArray(count)
        arr[0] = 0
        var k = 1
        for (idx in text.indices) if (text[idx] == '\n') arr[k++] = idx + 1
        starts = arr
    }

    /** 1 based line number containing offset. */
    fun lineOf(offset: Int): Int {
        var lo = 0
        var hi = starts.size - 1
        while (lo < hi) {
            val mid = (lo + hi + 1) ushr 1
            if (starts[mid] <= offset) lo = mid else hi = mid - 1
        }
        return lo + 1
    }

    val lineCount: Int get() = starts.size
}

/** Helpers that keep human readable output free of terminal control sequences. */
object SafeText {
    /**
     * Escapes C0 and C1 control characters, DEL, Unicode line separators, and bidi override and isolate characters as \uXXXX.
     * Newlines and tabs are kept only when allowLayout is true.
     */
    fun escapeControls(s: String, allowLayout: Boolean = false): String {
        var needs = false
        for (c in s) if (isControl(c, allowLayout)) { needs = true; break }
        if (!needs) return s
        val sb = StringBuilder(s.length + 16)
        for (c in s) {
            if (isControl(c, allowLayout)) sb.append("\\u").append(c.code.toString(16).padStart(4, '0'))
            else sb.append(c)
        }
        return sb.toString()
    }

    private fun isControl(c: Char, allowLayout: Boolean): Boolean {
        if (allowLayout && (c == '\n' || c == '\t')) return false
        val n = c.code
        return n < 0x20 || n == 0x7f || n in 0x80..0x9f || c == '\u2028' || c == '\u2029' || n in 0x202a..0x202e || n in 0x2066..0x2069
    }

    /** True when any path segment is exactly "..", which is traversal. Names like "..hidden" are fine. */
    fun hasTraversalSegment(path: String): Boolean {
        var start = 0
        val n = path.length
        var idx = 0
        while (idx <= n) {
            if (idx == n || path[idx] == '/' || path[idx] == '\\') {
                if (idx - start == 2 && path[start] == '.' && path[start + 1] == '.') return true
                start = idx + 1
            }
            idx++
        }
        return false
    }

    fun sha256Hex(bytes: ByteArray): String {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        return hex(md.digest(bytes))
    }

    fun hex(b: ByteArray): String {
        val sb = StringBuilder(b.size * 2)
        for (x in b) sb.append((x.toInt() and 0xff).toString(16).padStart(2, '0'))
        return sb.toString()
    }
}
