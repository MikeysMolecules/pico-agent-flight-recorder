package com.isu.flightrecorder

/**
 * Strict secret scrubber.
 *
 * Design rules:
 *  * No regular expressions at all. Every detector is a hand written scan, so there is no
 *    backtracking and no quadratic blowup on hostile input.
 *  * Each detector advances a cursor that never moves backwards, so the whole pass is linear
 *    in the input length (plus a bounded lookahead per candidate).
 *  * Findings never carry the secret value, only the category, offsets and line number.
 */
class Scrubber(private val envSecretValues: List<String> = emptyList()) {

    data class Span(val start: Int, val end: Int, val category: String)

    data class Finding(val category: String, val start: Int, val end: Int, val line: Int)

    data class Result(val text: String, val counts: Map<String, Int>, val total: Int)

    companion object {
        const val MAX_INPUT_CHARS = 20_000_000

        /** Environment variable names whose values are treated as secrets when found in text. */
        fun isSecretEnvName(name: String): Boolean {
            val u = name.uppercase()
            val words = listOf("SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "PRIVATE", "CREDENTIAL", "AUTH", "ACCESS_KEY", "WEBHOOK")
            for (w in words) if (u.contains(w)) return true
            return u.endsWith("_KEY") || u == "KEY"
        }

        /** Collect secret values from the current process environment (values of length 6 or more). */
        fun secretValuesFromEnvironment(env: Map<String, String> = System.getenv()): List<String> {
            val out = ArrayList<String>()
            for ((k, v) in env) if (isSecretEnvName(k) && v.length >= 6) out.add(v)
            out.sortByDescending { it.length }
            return out
        }

        private val KNOWN_CATEGORIES = setOf(
            "private_key", "env_secret_value", "auth_header", "cookie_header", "api_key_header",
            "aws_access_key", "github_token", "stripe_key", "slack_token", "twilio_key", "openai_key",
            "nebius_key", "pico_token", "zoho_token", "google_api_key", "jwt", "url_credentials",
            "secret_assignment", "email", "phone", "home_path", "image_embedded_text"
        )

        private val CATEGORY_ORDER = listOf(
            "private_key", "env_secret_value", "auth_header", "cookie_header", "api_key_header",
            "aws_access_key", "github_token", "stripe_key", "slack_token", "twilio_key", "openai_key",
            "nebius_key", "pico_token", "zoho_token", "google_api_key", "jwt", "url_credentials",
            "secret_assignment", "email", "phone", "home_path"
        )
    }

    private fun isWordChar(c: Char) = c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c == '_'
    private fun isAlnum(c: Char) = c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9'
    private fun isHex(c: Char) = c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'
    private fun isTokenChar(c: Char) = isAlnum(c) || c == '_' || c == '-' || c == '.' || c == '+' || c == '/' || c == '=' || c == '~'
    private fun isB64Url(c: Char) = isAlnum(c) || c == '_' || c == '-'

    private fun boundaryBefore(s: String, i: Int): Boolean = i == 0 || !isWordChar(s[i - 1])

    /** Case insensitive literal match at position i. */
    private fun matchAt(s: String, i: Int, lit: String): Boolean {
        if (i + lit.length > s.length) return false
        for (k in lit.indices) if (s[i + k].lowercaseChar() != lit[k].lowercaseChar()) return false
        return true
    }

    private fun runLength(s: String, from: Int, pred: (Char) -> Boolean, limit: Int = Int.MAX_VALUE): Int {
        var j = from
        val cap = if (limit == Int.MAX_VALUE) s.length else minOf(s.length, from + limit)
        while (j < cap && pred(s[j])) j++
        return j - from
    }

    private fun skipSpaces(s: String, from: Int, max: Int = 64): Int {
        var j = from
        while (j < s.length && j - from < max && (s[j] == ' ' || s[j] == '\t')) j++
        return j
    }

    /** End of the current line starting at [from]. */
    private fun lineEnd(s: String, from: Int): Int {
        var j = from
        while (j < s.length && s[j] != '\n' && s[j] != '\r') j++
        return j
    }

    /** Reads a value token starting at [from]: quoted string or run of value characters. Returns end offset. */
    private fun valueEnd(s: String, from: Int): Int {
        if (from >= s.length) return from
        val q = s[from]
        if (q == '"' || q == '\'') {
            var j = from + 1
            while (j < s.length && s[j] != q && s[j] != '\n') {
                if (s[j] == '\\' && j + 1 < s.length) j++
                j++
            }
            return if (j < s.length && s[j] == q) j + 1 else j
        }
        var j = from
        while (j < s.length) {
            val c = s[j]
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"' || c == '\'' || c == ',' || c == ';' || c == '&' || c == ')' || c == ']' || c == '}') break
            j++
        }
        return j
    }


    // PAFR-08: normalized view that percent-decodes and drops zero-width characters, with a map back to original offsets.
    private class NormView(val text: String, val origStart: IntArray, val origEnd: IntArray)

    private fun isZeroWidth(c: Char): Boolean {
        val n = c.code
        return n == 0x200B || n == 0x200C || n == 0x200D || n == 0x2060 || n == 0xFEFF
    }

    private fun hexVal(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }

    private fun needsNormalization(s: String): Boolean {
        for (i in s.indices) {
            val c = s[i]
            if (isZeroWidth(c)) return true
            if (c == '%' && i + 2 < s.length && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) return true
        }
        return false
    }

    private fun normalize(s: String): NormView {
        val out = StringBuilder(s.length)
        val starts = ArrayList<Int>(s.length)
        val ends = ArrayList<Int>(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (isZeroWidth(c)) { i++; continue }
            if (c == '%' && i + 2 < s.length && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) {
                val runStart = i
                val bytes = java.io.ByteArrayOutputStream()
                while (i + 2 < s.length && s[i] == '%' && hexVal(s[i + 1]) >= 0 && hexVal(s[i + 2]) >= 0) {
                    bytes.write(hexVal(s[i + 1]) * 16 + hexVal(s[i + 2]))
                    i += 3
                }
                val runEnd = i
                val decoded = try {
                    Charsets.UTF_8.newDecoder()
                        .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                        .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                        .decode(java.nio.ByteBuffer.wrap(bytes.toByteArray())).toString()
                } catch (e: Exception) {
                    String(bytes.toByteArray(), Charsets.ISO_8859_1)
                }
                for (d in decoded) {
                    if (isZeroWidth(d)) continue
                    out.append(d)
                    starts.add(runStart)
                    ends.add(runEnd)
                }
                continue
            }
            out.append(c)
            starts.add(i)
            ends.add(i + 1)
            i++
        }
        return NormView(out.toString(), starts.toIntArray(), ends.toIntArray())
    }

    /** Detects spans on the normalized view and maps them back to offsets in the original text. */
    private fun spansForOriginal(s: String): Pair<List<Span>, String> {
        if (!needsNormalization(s)) return Pair(findSpans(s), s)
        val view = normalize(s)
        val mapped = ArrayList<Span>()
        for (sp in findSpans(view.text)) {
            if (sp.end <= sp.start || sp.start >= view.origStart.size) continue
            val a = view.origStart[sp.start]
            val b = view.origEnd[minOf(sp.end, view.origEnd.size) - 1]
            if (b > a) mapped.add(Span(a, b, sp.category))
        }
        return Pair(mapped, s)
    }

    fun findSpans(s: String): List<Span> {
        val spans = ArrayList<Span>()
        findPrivateKeys(s, spans)
        findEnvValues(s, spans)
        findHeaders(s, spans)
        findPrefixedTokens(s, spans)
        findJwts(s, spans)
        findUrlCredentials(s, spans)
        findAssignments(s, spans)
        findEmails(s, spans)
        findPhones(s, spans)
        findHomePaths(s, spans)
        return spans
    }

    private fun findPrivateKeys(s: String, out: MutableList<Span>) {
        val begin = "-----BEGIN "
        var i = 0
        while (true) {
            val b = s.indexOf(begin, i)
            if (b < 0) return
            val headerEnd = s.indexOf("-----", b + begin.length)
            if (headerEnd < 0) return
            val label = s.substring(b + begin.length, headerEnd)
            i = b + begin.length
            if (!label.contains("PRIVATE KEY")) continue
            val bodyStart = headerEnd + 5
            val endMarker = "-----END "
            val e = s.indexOf(endMarker, bodyStart)
            var end: Int
            if (e < 0) {
                // No closing marker: the rest of the text is treated as key material, then stop.
                out.add(Span(b, s.length, "private_key"))
                return
            }
            if (e >= 0) {
                val close = s.indexOf("-----", e + endMarker.length)
                end = if (close >= 0) close + 5 else s.length
                // include trailing newline free block only
            } else {
                end = s.length
            }
            out.add(Span(b, end, "private_key"))
            i = maxOf(i, end)
        }
    }

    private fun findEnvValues(s: String, out: MutableList<Span>) {
        for (v in envSecretValues) {
            if (v.length < 6) continue
            var i = 0
            while (true) {
                val p = s.indexOf(v, i)
                if (p < 0) break
                out.add(Span(p, p + v.length, "env_secret_value"))
                i = p + v.length
            }
        }
    }

    private fun findHeaders(s: String, out: MutableList<Span>) {
        var i = 0
        while (i < s.length) {
            val c = s[i]
            val lower = c.lowercaseChar()
            if ((lower == 'a' || lower == 'c' || lower == 'x' || lower == 'p' || lower == 'b') && boundaryBefore(s, i)) {
                if (matchAt(s, i, "authorization") || matchAt(s, i, "proxy-authorization")) {
                    val nameLen = if (lower == 'p') 19 else 13
                    val after = headerValueStart(s, i + nameLen)
                    if (after > 0) {
                        var vStart = after
                        // keep the scheme word (Bearer, Basic) visible, redact the credential
                        val schemeLen = runLength(s, vStart, { isAlnum(it) }, 20)
                        if (schemeLen in 3..15) {
                            val k = skipSpaces(s, vStart + schemeLen, 8)
                            if (k > vStart + schemeLen && k < s.length && s[k] != '\n' && s[k] != '\r') vStart = k
                        }
                        val vEnd = lineEnd(s, vStart)
                        val trimmedEnd = trimRight(s, vStart, vEnd)
                        if (trimmedEnd > vStart && !alreadyRedacted(s, vStart, trimmedEnd)) out.add(Span(vStart, trimmedEnd, "auth_header"))
                        i = maxOf(i + 1, vEnd)
                        continue
                    }
                } else if (matchAt(s, i, "cookie") || matchAt(s, i, "set-cookie")) {
                    val nameLen = if (lower == 's') 10 else 6
                    val after = headerValueStart(s, i + nameLen)
                    if (after > 0) {
                        val vEnd = lineEnd(s, after)
                        val trimmedEnd = trimRight(s, after, vEnd)
                        if (trimmedEnd > after && !alreadyRedacted(s, after, trimmedEnd)) out.add(Span(after, trimmedEnd, "cookie_header"))
                        i = maxOf(i + 1, vEnd)
                        continue
                    }
                } else if (matchAt(s, i, "x-api-key") || matchAt(s, i, "x-auth-token") || matchAt(s, i, "api-key") || matchAt(s, i, "x-pico-token")) {
                    val nameLen = when {
                        matchAt(s, i, "x-api-key") -> 9
                        matchAt(s, i, "x-auth-token") -> 12
                        matchAt(s, i, "x-pico-token") -> 12
                        else -> 7
                    }
                    val after = headerValueStart(s, i + nameLen)
                    if (after > 0) {
                        val vEnd = valueEnd(s, after)
                        if (vEnd > after && !alreadyRedacted(s, after, vEnd)) out.add(Span(after, vEnd, "api_key_header"))
                        i = maxOf(i + 1, vEnd)
                        continue
                    }
                } else if (matchAt(s, i, "bearer")) {
                    val k = skipSpaces(s, i + 6, 8)
                    if (k > i + 6 && k < s.length) {
                        val vEnd = k + runLength(s, k, { isTokenChar(it) && it != '=' })
                        if (vEnd - k >= 8 && !alreadyRedacted(s, k, vEnd)) out.add(Span(k, vEnd, "auth_header"))
                        i = maxOf(i + 1, vEnd)
                        continue
                    }
                }
            }
            i++
        }
    }

    /** If a header separator (':' or '=' with optional quote and spaces) follows, return value start, else -1. */
    private fun headerValueStart(s: String, from: Int): Int {
        var j = from
        if (j < s.length && (s[j] == '"' || s[j] == '\'')) j++
        j = skipSpaces(s, j, 8)
        if (j >= s.length || (s[j] != ':' && s[j] != '=')) return -1
        j++
        j = skipSpaces(s, j, 8)
        if (j < s.length && (s[j] == '"' || s[j] == '\'')) j++
        return j
    }

    private fun trimRight(s: String, start: Int, end: Int): Int {
        var e = end
        while (e > start && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '"' || s[e - 1] == '\'' || s[e - 1] == ',')) e--
        return e
    }

    /** PAFR-05: only an exact [REDACTED:<known category>] marker counts as already redacted. */
    private fun alreadyRedacted(s: String, start: Int, end: Int): Boolean {
        if (end > s.length || end <= start) return false
        val markerEnd = redactionMarkerEnd(s, start)
        // Value readers stop before the closing bracket, so a span that ends just before it still covers the exact marker.
        return markerEnd == end || (markerEnd == end + 1 && s[end] == ']')
    }

    /** Returns the end offset of an exact known redaction marker starting at [start], or -1. */
    private fun redactionMarkerEnd(s: String, start: Int): Int {
        val prefix = "[REDACTED:"
        if (!s.startsWith(prefix, start)) return -1
        val close = s.indexOf(']', start + prefix.length)
        if (close < 0 || close - (start + prefix.length) > 40) return -1
        val category = s.substring(start + prefix.length, close)
        return if (category in KNOWN_CATEGORIES) close + 1 else -1
    }

    private fun isKnownRedactionMarker(s: String, start: Int, end: Int): Boolean {
        if (end <= start) return false
        val markerEnd = redactionMarkerEnd(s, start)
        return markerEnd == end || (markerEnd == end + 1 && s[end] == ']')
    }

    private fun findPrefixedTokens(s: String, out: MutableList<Span>) {
        var i = 0
        val n = s.length
        while (i < n) {
            val c = s[i]
            if (!boundaryBefore(s, i)) { i++; continue }
            var matched = false
            when (c) {
                'A' -> {
                    if ((s.startsWith("AKIA", i) || s.startsWith("ASIA", i) || s.startsWith("ABIA", i) || s.startsWith("ACCA", i))) {
                        val len = runLength(s, i + 4, { it in 'A'..'Z' || it in '0'..'9' }, 17)
                        if (len == 16) { out.add(Span(i, i + 20, "aws_access_key")); i += 20; matched = true }
                    } else if (s.startsWith("AC", i)) {
                        val len = runLength(s, i + 2, { isHex(it) }, 33)
                        if (len == 32) { out.add(Span(i, i + 34, "twilio_key")); i += 34; matched = true }
                    } else if (s.startsWith("AIza", i)) {
                        val len = runLength(s, i + 4, { isAlnum(it) || it == '_' || it == '-' }, 36)
                        if (len == 35) { out.add(Span(i, i + 39, "google_api_key")); i += 39; matched = true }
                    }
                }
                'S' -> {
                    if (s.startsWith("SK", i)) {
                        val len = runLength(s, i + 2, { isHex(it) }, 33)
                        if (len == 32) { out.add(Span(i, i + 34, "twilio_key")); i += 34; matched = true }
                    }
                }
                'g' -> {
                    val prefixes = listOf("ghp_", "gho_", "ghu_", "ghs_", "ghr_")
                    for (p in prefixes) if (s.startsWith(p, i)) {
                        val len = runLength(s, i + 4, { isAlnum(it) }, 256)
                        if (len >= 20) { out.add(Span(i, i + 4 + len, "github_token")); i += 4 + len; matched = true }
                        break
                    }
                    if (!matched && s.startsWith("github_pat_", i)) {
                        val len = runLength(s, i + 11, { isAlnum(it) || it == '_' }, 256)
                        if (len >= 20) { out.add(Span(i, i + 11 + len, "github_token")); i += 11 + len; matched = true }
                    }
                }
                's', 'r', 'p', 'P', 'w' -> {
                    if (c == 's' || c == 'r') {
                        for (p in listOf("sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_")) if (s.startsWith(p, i)) {
                            val len = runLength(s, i + 8, { isAlnum(it) }, 256)
                            if (len >= 16) { out.add(Span(i, i + 8 + len, "stripe_key")); i += 8 + len; matched = true }
                            break
                        }
                        if (!matched && c == 's') {
                            for (p in listOf("sk-", "sk_")) if (s.startsWith(p, i)) {
                                var len = runLength(s, i + 3, { isAlnum(it) || it == '_' || it == '-' }, 512)
                                if (len >= 20) { out.add(Span(i, i + 3 + len, "openai_key")); i += 3 + len; matched = true }
                                break
                            }
                        }
                    }
                    if (!matched && (c == 'p' || c == 'P') && (matchAt(s, i, "pico_") || matchAt(s, i, "pico-"))) {
                        val len = runLength(s, i + 5, { isAlnum(it) || it == '_' || it == '-' }, 256)
                        if (len >= 20 && countDigits(s, i + 5, i + 5 + len) >= 4) { out.add(Span(i, i + 5 + len, "pico_token")); i += 5 + len; matched = true }
                    }
                    if (!matched && s.startsWith("whsec_", i)) {
                        val len = runLength(s, i + 6, { isAlnum(it) }, 256)
                        if (len >= 16) { out.add(Span(i, i + 6 + len, "stripe_key")); i += 6 + len; matched = true }
                    }
                }
                'x' -> {
                    for (p in listOf("xoxb-", "xoxp-", "xoxa-", "xapp-")) if (s.startsWith(p, i)) {
                        val len = runLength(s, i + 5, { isAlnum(it) || it == '-' }, 256)
                        if (len >= 10) { out.add(Span(i, i + 5 + len, "slack_token")); i += 5 + len; matched = true }
                        break
                    }
                }
                '1' -> {
                    if (s.startsWith("1000.", i)) {
                        val a = runLength(s, i + 5, { isHex(it) }, 65)
                        if (a in 30..64 && i + 5 + a < n && s[i + 5 + a] == '.') {
                            val b = runLength(s, i + 6 + a, { isHex(it) }, 65)
                            if (b in 30..64) { out.add(Span(i, i + 6 + a + b, "zoho_token")); i += 6 + a + b; matched = true }
                        }
                    }
                }
                'n', 'N' -> {
                    // Nebius style credentials are caught by name based rules; this catches an explicit "nebius" prefixed key form.
                    if (matchAt(s, i, "nebius_") || matchAt(s, i, "nebius-")) {
                        val len = runLength(s, i + 7, { isAlnum(it) || it == '_' || it == '-' }, 256)
                        if (len >= 20 && countDigits(s, i + 7, i + 7 + len) >= 4) { out.add(Span(i, i + 7 + len, "nebius_key")); i += 7 + len; matched = true }
                    }
                }
            }
            if (!matched) i++
        }
    }

    private fun countDigits(s: String, from: Int, to: Int): Int {
        var c = 0
        for (k in from until to) if (s[k] in '0'..'9') c++
        return c
    }

    private fun hasDigit(s: String, from: Int, to: Int): Boolean {
        for (k in from until to) if (s[k] in '0'..'9') return true
        return false
    }

    private fun findJwts(s: String, out: MutableList<Span>) {
        var i = 0
        while (true) {
            val p = s.indexOf("eyJ", i)
            if (p < 0) return
            i = p + 3
            if (!boundaryBefore(s, p)) continue
            val a = runLength(s, p, { isB64Url(it) }, 8192)
            var j = p + a
            if (a < 10 || j >= s.length || s[j] != '.') continue
            val b = runLength(s, j + 1, { isB64Url(it) }, 16384)
            if (b < 2) continue
            j = j + 1 + b
            var end = j
            if (j < s.length && s[j] == '.') {
                val cLen = runLength(s, j + 1, { isB64Url(it) }, 8192)
                end = j + 1 + cLen
            }
            out.add(Span(p, end, "jwt"))
            i = end
        }
    }

    private fun findUrlCredentials(s: String, out: MutableList<Span>) {
        var i = 0
        while (true) {
            val p = s.indexOf("://", i)
            if (p < 0) return
            i = p + 3
            val authEnd = runLength(s, p + 3, { it != '/' && it != ' ' && it != '\n' && it != '\r' && it != '\t' && it != '"' && it != '\'' }, 2048) + p + 3
            // find '@' inside authority
            var at = -1
            var k = p + 3
            while (k < authEnd) { if (s[k] == '@') { at = k; break }; k++ }
            if (at < 0) continue
            var colon = -1
            k = p + 3
            while (k < at) { if (s[k] == ':') { colon = k; break }; k++ }
            if (colon < 0 || colon + 1 >= at) continue
            if (!alreadyRedacted(s, colon + 1, at)) out.add(Span(colon + 1, at, "url_credentials"))
            i = at
        }
    }

    private val assignmentNames = listOf(
        "password", "passwd", "pwd", "secret", "client_secret", "clientsecret", "token", "access_token",
        "refresh_token", "auth_token", "api_key", "apikey", "api-key", "private_key", "app_password",
        "credential", "credentials", "session_key", "signing_key", "webhook_secret"
    )

    private fun findAssignments(s: String, out: MutableList<Span>) {
        var i = 0
        val n = s.length
        while (i < n) {
            val c = s[i].lowercaseChar()
            if (c in 'a'..'z' && (i == 0 || !isAlnum(s[i - 1]))) {
                // read identifier (letters, digits, _, -)
                val idLen = runLength(s, i, { isAlnum(it) || it == '_' || it == '-' }, 64)
                if (idLen in 3..64) {
                    val ident = s.substring(i, i + idLen).lowercase()
                    if (isSecretIdentifier(ident)) {
                        var j = i + idLen
                        if (j < n && (s[j] == '"' || s[j] == '\'')) j++
                        j = skipSpaces(s, j, 8)
                        if (j < n && (s[j] == '=' || s[j] == ':')) {
                            j++
                            j = skipSpaces(s, j, 8)
                            val quoted = j < n && (s[j] == '"' || s[j] == '\'')
                            val vEnd = valueEnd(s, j)
                            val vStart = if (quoted) j + 1 else j
                            val vStop = if (quoted && vEnd > j && (s[vEnd - 1] == s[j])) vEnd - 1 else vEnd
                            if (vStop > vStart && looksLikeSecretValue(s, vStart, vStop, quoted)) {
                                out.add(Span(vStart, vStop, "secret_assignment"))
                            }
                            i = maxOf(i + idLen, vEnd)
                            continue
                        }
                    }
                    i += idLen
                    continue
                }
            }
            i++
        }
    }

    private fun isSecretIdentifier(ident: String): Boolean {
        for (name in assignmentNames) {
            if (ident == name) return true
            if (ident.endsWith("_" + name) || ident.endsWith("-" + name)) return true
        }
        return ident.endsWith("_secret") || ident.endsWith("_token") || ident.endsWith("_password") || ident.endsWith("_key") && (ident.contains("api") || ident.contains("private") || ident.contains("secret"))
    }

    private fun looksLikeSecretValue(s: String, start: Int, end: Int, quoted: Boolean): Boolean {
        val len = end - start
        if (len < 6) return false
        if (isKnownRedactionMarker(s, start, end)) return false
        if (s[start] == '$' || s[start] == '<' || s[start] == '{' || s[start] == '%') return false
        val v = s.substring(start, end).lowercase()
        val placeholders = listOf("true", "false", "null", "none", "changeme", "example", "placeholder", "redacted", "your_", "xxx", "required", "string", "undefined")
        for (p in placeholders) if (v == p || v.startsWith(p)) return false
        if (!quoted && len < 8) return false
        return true
    }

    private fun isEmailLocal(c: Char) = isAlnum(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
    private fun isDomainChar(c: Char) = isAlnum(c) || c == '.' || c == '-'

    private fun findEmails(s: String, out: MutableList<Span>) {
        var i = 0
        val n = s.length
        while (i < n) {
            if (s[i] != '@') { i++; continue }
            // expand left
            var l = i
            while (l > 0 && isEmailLocal(s[l - 1])) l--
            while (l < i && (s[l] == '.' || s[l] == '-' || s[l] == '+')) l++
            // expand right
            var r = i + 1
            while (r < n && isDomainChar(s[r])) r++
            while (r > i + 1 && (s[r - 1] == '.' || s[r - 1] == '-')) r--
            val at = i
            i = maxOf(i + 1, r)
            if (l >= at) continue
            if (at + 1 >= r) continue
            // domain must contain a dot followed by at least two letters
            var dot = -1
            for (k in at + 1 until r) if (s[k] == '.') dot = k
            if (dot < 0 || r - dot - 1 < 2) continue
            var letters = true
            for (k in dot + 1 until r) if (!(s[k] in 'a'..'z' || s[k] in 'A'..'Z')) letters = false
            if (!letters) continue
            if (l > 0 && s[l - 1] == '[' ) { /* fine */ }
            out.add(Span(l, r, "email"))
        }
    }

    private fun findPhones(s: String, out: MutableList<Span>) {
        var i = 0
        val n = s.length
        while (i < n) {
            val c = s[i]
            val startsPlus = c == '+' && i + 1 < n && s[i + 1] in '0'..'9'
            val startsParen = c == '(' && i + 1 < n && s[i + 1] in '0'..'9'
            val startsDigit = c in '0'..'9'
            if (!(startsPlus || startsParen || startsDigit)) { i++; continue }
            if (i > 0 && (isAlnum(s[i - 1]) || s[i - 1] == '_' || s[i - 1] == '.' || s[i - 1] == '/' || s[i - 1] == '-' || s[i - 1] == ':')) {
                // inside a word, path, version or time; skip the whole run
                i += 1 + runLength(s, i + 1, { isAlnum(it) || it == '-' || it == '.' || it == '_' })
                continue
            }
            var j = i
            var digits = 0
            var seps = 0
            var plus = false
            var bad = false
            if (startsPlus) { plus = true; j++ }
            while (j < n) {
                val d = s[j]
                if (d in '0'..'9') { digits++; j++; continue }
                if (d == ' ' || d == '-' || d == '.' || d == '(' || d == ')') {
                    // separator must sit between digits (or after '(' at start)
                    val prevDigit = j > i && (s[j - 1] in '0'..'9' || s[j - 1] == ')') || (d == '(' && j == i)
                    val nextDigit = j + 1 < n && s[j + 1] in '0'..'9' || (d == ')' )
                    if (d == ' ' && !(j + 1 < n && (s[j + 1] in '0'..'9' || s[j + 1] == '('))) break
                    if (!prevDigit || !nextDigit) break
                    seps++
                    j++
                    continue
                }
                break
            }
            var end = j
            while (end > i && !(s[end - 1] in '0'..'9')) end--
            val after = if (end < n) s[end] else ' '
            val afterBad = isAlnum(after) || after == '_' || after == '/' || after == '@' || (after == '.' && end + 1 < n && s[end + 1] in '0'..'9') || (after == '-' && end + 1 < n && isAlnum(s[end + 1])) || (after == ':' && end + 1 < n && s[end + 1] in '0'..'9')
            val candidate = s.substring(i, end)
            val ok = !bad && !afterBad && (
                (plus && digits in 10..15) ||
                (!plus && digits in 10..11 && seps >= 1 && looksGrouped(candidate))
            ) && !looksLikeDate(candidate) && !looksLikeTimestampDigits(candidate, plus)
            if (ok) {
                out.add(Span(i, end, "phone"))
                i = maxOf(end, i + 1)
            } else {
                i = maxOf(j, i + 1)
            }
        }
    }

    /** North American style grouping or a plus prefixed international number. */
    private fun looksGrouped(c: String): Boolean {
        if (c.startsWith("(")) return true
        // groups separated by space, dash or dot: 3 3 4 or 1 3 3 4 or 3 4 etc.
        val groups = ArrayList<Int>()
        var cur = 0
        for (ch in c) {
            if (ch in '0'..'9') cur++ else if (ch == ' ' || ch == '-' || ch == '.') { if (cur > 0) groups.add(cur); cur = 0 }
        }
        if (cur > 0) groups.add(cur)
        if (groups.size < 3) return false
        val last = groups.last()
        return last == 4 && groups[groups.size - 2] == 3
    }

    private fun looksLikeDate(c: String): Boolean {
        // YYYY-MM-DD or YYYY.MM.DD
        if (c.length >= 10 && c[4] == c[7] && (c[4] == '-' || c[4] == '.') && c[0] in '1'..'2') {
            var all = true
            for (k in 0 until 10) if (k != 4 && k != 7 && !(c[k] in '0'..'9')) all = false
            if (all) return true
        }
        return false
    }

    private fun looksLikeTimestampDigits(c: String, plus: Boolean): Boolean {
        if (plus) return false
        var digits = 0
        var seps = 0
        for (ch in c) if (ch in '0'..'9') digits++ else seps++
        return digits >= 13 && seps == 0
    }

    private fun isPathTerminator(c: Char): Boolean =
        c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '"' || c == '\'' || c == ',' || c == ';' ||
        c == ')' || c == ']' || c == '}' || c == '>' || c == '<' || c == '|' || c == '`' || c.code < 0x20

    /**
     * Redacts the whole local home path, for example /Users/name/Projects/app, /home/name/work and
     * C:\Users\name\app, from the home root through the end of the path token.
     */
    /**
     * Redacts the whole local home path, for example /Users/name/Projects/app, /home/name/work and
     * C:\Users\name\app, from the home root through the end of the path token.
     * One forward pass: after each candidate the cursor moves past it, and a failed literal
     * comparison stops at the first differing character, so the scan is linear.
     */
    private fun findHomePaths(s: String, out: MutableList<Span>) {
        val n = s.length
        var i = 0
        while (i < n) {
            val c = s[i]
            var prefix = 0
            var start = i
            if (c == '/') {
                if (s.startsWith("/Users/", i)) prefix = 7
                else if (s.startsWith("/home/", i)) prefix = 6
            } else if (c == ':' && s.startsWith(":\\Users\\", i)) {
                prefix = 8
                if (i > 0 && s[i - 1].isLetter() && (i < 2 || !isAlnum(s[i - 2]))) start = i - 1
            }
            if (prefix == 0) { i++; continue }
            val userStart = i + prefix
            var u = userStart
            while (u < n && (isAlnum(s[u]) || s[u] == '.' || s[u] == '_' || s[u] == '-')) u++
            if (u == userStart || redactionMarkerEnd(s, userStart) > 0) { i = userStart; continue }
            var end = u
            while (end < n && !isPathTerminator(s[end])) end++
            while (end > u && (s[end - 1] == '.' || s[end - 1] == ':')) end--
            out.add(Span(start, end, "home_path"))
            i = maxOf(end, userStart)
        }
    }

    /** Applies spans, resolving overlaps by keeping the earliest start and the longest span. */
    fun scrub(s: String): Result {
        if (s.length > MAX_INPUT_CHARS) throw IllegalArgumentException("input longer than " + MAX_INPUT_CHARS + " characters")
        val spans = spansForOriginal(s).first.sortedWith(compareBy<Span> { it.start }.thenByDescending { it.end })
        val sb = StringBuilder(s.length)
        val counts = LinkedHashMap<String, Int>()
        var pos = 0
        var total = 0
        for (sp in spans) {
            if (sp.start < pos) continue
            if (sp.end <= sp.start) continue
            sb.append(s, pos, sp.start)
            sb.append("[REDACTED:").append(sp.category).append(']')
            counts[sp.category] = (counts[sp.category] ?: 0) + 1
            total++
            pos = sp.end
        }
        sb.append(s, pos, s.length)
        val ordered = LinkedHashMap<String, Int>()
        for (c in CATEGORY_ORDER) counts[c]?.let { ordered[c] = it }
        for ((k, v) in counts) if (!ordered.containsKey(k)) ordered[k] = v
        return Result(sb.toString(), ordered, total)
    }

    /** Residual scan used by verify: returns findings for anything the scrubber would still redact. */
    fun residualFindings(s: String): List<Finding> {
        val lines = LineIndex(s)
        val spans = spansForOriginal(s).first.filter { sp ->
            sp.end > sp.start && !isKnownRedactionMarker(s, sp.start, sp.end)
        }.sortedBy { it.start }
        val out = ArrayList<Finding>()
        var pos = -1
        for (sp in spans) {
            if (sp.start < pos) continue
            out.add(Finding(sp.category, sp.start, sp.end, lines.lineOf(sp.start)))
            pos = sp.end
        }
        return out
    }
}
