package com.isu.flightrecorder

/**
 * Minimal JSON model, parser and canonical writer. No third party dependencies.
 * The parser is a single pass recursive descent parser with a depth cap, so it runs in linear time.
 */
sealed class Json {
    object Null : Json()
    data class Bool(val value: Boolean) : Json()
    /** Numbers are kept as their literal text so canonical output is stable. */
    data class Num(val literal: String) : Json()
    data class Str(val value: String) : Json()
    data class Arr(val items: MutableList<Json>) : Json()
    data class Obj(val fields: LinkedHashMap<String, Json>) : Json()

    fun asObj(): Obj? = this as? Obj
    fun asArr(): Arr? = this as? Arr
    fun asStr(): String? = (this as? Str)?.value
    fun asLong(): Long? = (this as? Num)?.literal?.toLongOrNull()
        ?: (this as? Num)?.literal?.toDoubleOrNull()?.toLong()

    fun get(key: String): Json? = (this as? Obj)?.fields?.get(key)

    companion object {
        fun of(s: String?): Json = if (s == null) Null else Str(s)
        fun of(n: Long): Json = Num(n.toString())
        fun of(n: Int): Json = Num(n.toString())
        fun of(b: Boolean): Json = Bool(b)
        fun obj(vararg pairs: Pair<String, Json>): Obj {
            val m = LinkedHashMap<String, Json>()
            for ((k, v) in pairs) m[k] = v
            return Obj(m)
        }
        fun arr(items: List<Json>): Arr = Arr(items.toMutableList())

        fun parse(text: String): Json = JsonParser(text).parseDocument()

        /** Canonical form: object keys sorted by UTF-16 code unit order, no insignificant whitespace. */
        fun canonical(j: Json): String {
            val sb = StringBuilder()
            writeCanonical(j, sb)
            return sb.toString()
        }

        /** Pretty form for human viewing. Keys keep insertion order. */
        fun pretty(j: Json): String {
            val sb = StringBuilder()
            writePretty(j, sb, 0)
            sb.append('\n')
            return sb.toString()
        }

        private fun writeCanonical(j: Json, sb: StringBuilder) {
            when (j) {
                is Null -> sb.append("null")
                is Bool -> sb.append(if (j.value) "true" else "false")
                is Num -> sb.append(j.literal)
                is Str -> writeString(j.value, sb)
                is Arr -> {
                    sb.append('[')
                    for ((i, it) in j.items.withIndex()) {
                        if (i > 0) sb.append(',')
                        writeCanonical(it, sb)
                    }
                    sb.append(']')
                }
                is Obj -> {
                    sb.append('{')
                    val keys = j.fields.keys.sorted()
                    for ((i, k) in keys.withIndex()) {
                        if (i > 0) sb.append(',')
                        writeString(k, sb)
                        sb.append(':')
                        writeCanonical(j.fields[k]!!, sb)
                    }
                    sb.append('}')
                }
            }
        }

        private fun writePretty(j: Json, sb: StringBuilder, depth: Int) {
            val pad = "  ".repeat(depth)
            val padIn = "  ".repeat(depth + 1)
            when (j) {
                is Arr -> {
                    if (j.items.isEmpty()) { sb.append("[]"); return }
                    sb.append("[\n")
                    for ((i, it) in j.items.withIndex()) {
                        sb.append(padIn)
                        writePretty(it, sb, depth + 1)
                        if (i < j.items.size - 1) sb.append(',')
                        sb.append('\n')
                    }
                    sb.append(pad).append(']')
                }
                is Obj -> {
                    if (j.fields.isEmpty()) { sb.append("{}"); return }
                    sb.append("{\n")
                    val entries = j.fields.entries.toList()
                    for ((i, e) in entries.withIndex()) {
                        sb.append(padIn)
                        writeString(e.key, sb)
                        sb.append(": ")
                        writePretty(e.value, sb, depth + 1)
                        if (i < entries.size - 1) sb.append(',')
                        sb.append('\n')
                    }
                    sb.append(pad).append('}')
                }
                else -> writeCanonical(j, sb)
            }
        }

        fun writeString(s: String, sb: StringBuilder) {
            sb.append('"')
            for (c in s) {
                when (c) {
                    '"' -> sb.append("\\\"")
                    '\\' -> sb.append("\\\\")
                    '\n' -> sb.append("\\n")
                    '\r' -> sb.append("\\r")
                    '\t' -> sb.append("\\t")
                    '\b' -> sb.append("\\b")
                    '\u000C' -> sb.append("\\f")
                    else -> if (c.code < 0x20 || c.code == 0x7f || c.code in 0x80..0x9f || c == '\u2028' || c == '\u2029' || c.code in 0x202a..0x202e || c.code in 0x2066..0x2069) {
                        sb.append("\\u").append(c.code.toString(16).padStart(4, '0'))
                    } else sb.append(c)
                }
            }
            sb.append('"')
        }
    }
}

class JsonException(message: String) : Exception(message)

private class JsonParser(private val s: String) {
    private var i = 0
    private val maxDepth = 200

    fun parseDocument(): Json {
        skipWs()
        val v = parseValue(0)
        skipWs()
        if (i != s.length) throw JsonException("trailing content at offset " + i)
        return v
    }

    private fun skipWs() {
        while (i < s.length) {
            val c = s[i]
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') i++ else break
        }
    }

    private fun parseValue(depth: Int): Json {
        if (depth > maxDepth) throw JsonException("nesting deeper than " + maxDepth)
        if (i >= s.length) throw JsonException("unexpected end of input")
        return when (val c = s[i]) {
            '{' -> parseObj(depth)
            '[' -> parseArr(depth)
            '"' -> Json.Str(parseString())
            't' -> { expect("true"); Json.Bool(true) }
            'f' -> { expect("false"); Json.Bool(false) }
            'n' -> { expect("null"); Json.Null }
            else -> if (c == '-' || c in '0'..'9') parseNum() else throw JsonException("unexpected character at offset " + i)
        }
    }

    private fun expect(lit: String) {
        if (!s.startsWith(lit, i)) throw JsonException("invalid literal at offset " + i)
        i += lit.length
    }

    private fun parseObj(depth: Int): Json {
        i++
        val m = LinkedHashMap<String, Json>()
        skipWs()
        if (i < s.length && s[i] == '}') { i++; return Json.Obj(m) }
        while (true) {
            skipWs()
            if (i >= s.length || s[i] != '"') throw JsonException("expected object key at offset " + i)
            val k = parseString()
            skipWs()
            if (i >= s.length || s[i] != ':') throw JsonException("expected colon at offset " + i)
            i++
            skipWs()
            m[k] = parseValue(depth + 1)
            skipWs()
            if (i >= s.length) throw JsonException("unterminated object")
            if (s[i] == ',') { i++; continue }
            if (s[i] == '}') { i++; break }
            throw JsonException("expected comma or closing brace at offset " + i)
        }
        return Json.Obj(m)
    }

    private fun parseArr(depth: Int): Json {
        i++
        val list = mutableListOf<Json>()
        skipWs()
        if (i < s.length && s[i] == ']') { i++; return Json.Arr(list) }
        while (true) {
            skipWs()
            list.add(parseValue(depth + 1))
            skipWs()
            if (i >= s.length) throw JsonException("unterminated array")
            if (s[i] == ',') { i++; continue }
            if (s[i] == ']') { i++; break }
            throw JsonException("expected comma or closing bracket at offset " + i)
        }
        return Json.Arr(list)
    }

    private fun parseString(): String {
        i++
        val sb = StringBuilder()
        while (true) {
            if (i >= s.length) throw JsonException("unterminated string")
            val c = s[i++]
            if (c == '"') break
            if (c == '\\') {
                if (i >= s.length) throw JsonException("unterminated escape")
                when (val e = s[i++]) {
                    '"' -> sb.append('"')
                    '\\' -> sb.append('\\')
                    '/' -> sb.append('/')
                    'b' -> sb.append('\b')
                    'f' -> sb.append('\u000C')
                    'n' -> sb.append('\n')
                    'r' -> sb.append('\r')
                    't' -> sb.append('\t')
                    'u' -> {
                        if (i + 4 > s.length) throw JsonException("short unicode escape")
                        val hex = s.substring(i, i + 4)
                        val code = hex.toIntOrNull(16) ?: throw JsonException("bad unicode escape")
                        sb.append(code.toChar())
                        i += 4
                    }
                    else -> throw JsonException("bad escape \\" + e)
                }
            } else sb.append(c)
        }
        return sb.toString()
    }

    private fun parseNum(): Json {
        val start = i
        if (s[i] == '-') i++
        if (i >= s.length) throw JsonException("bad number")
        if (s[i] == '0') i++ else {
            if (s[i] !in '1'..'9') throw JsonException("bad number at offset " + start)
            while (i < s.length && s[i] in '0'..'9') i++
        }
        if (i < s.length && s[i] == '.') {
            i++
            if (i >= s.length || s[i] !in '0'..'9') throw JsonException("bad fraction")
            while (i < s.length && s[i] in '0'..'9') i++
        }
        if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
            i++
            if (i < s.length && (s[i] == '+' || s[i] == '-')) i++
            if (i >= s.length || s[i] !in '0'..'9') throw JsonException("bad exponent")
            while (i < s.length && s[i] in '0'..'9') i++
        }
        return Json.Num(s.substring(start, i))
    }
}
