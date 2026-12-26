package com.isu.flightrecorder

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFilePermission

/** Options for a record run. Any non object or missing option falls back to the default. */
data class RecordOptions(
    val maxDepth: Int = 8,
    val maxFiles: Int = 500,
    val maxFileBytes: Long = 8_000_000,
    val title: String? = null
) {
    companion object {
        fun fromJson(options: Json?): RecordOptions {
            val o = options as? Json.Obj ?: return RecordOptions()
            val d = RecordOptions()
            fun intOpt(name: String, def: Int, lo: Int, hi: Int): Int {
                val v = o.fields[name]?.asLong() ?: return def
                if (v < lo || v > hi) return def
                return v.toInt()
            }
            val title = o.fields["title"]?.asStr()
            return RecordOptions(
                maxDepth = intOpt("maxDepth", d.maxDepth, 0, 64),
                maxFiles = intOpt("maxFiles", d.maxFiles, 1, 100_000),
                maxFileBytes = intOpt("maxFileBytes", d.maxFileBytes.toInt(), 1, 64_000_000).toLong(),
                title = title
            )
        }
    }
}

class InputException(message: String, val exitCode: Int = 2) : Exception(message)

data class RawStep(
    val ts: String?,
    val elapsedMs: Long?,
    val kind: String,
    val action: String,
    val detail: String,
    val status: String,
    val screenshot: String?,
    val source: String,
    val sourceLine: Int
)

data class RawCheck(val name: String, val status: String, val detail: String, val source: String)

data class RawFrame(val name: String, val bytes: ByteArray, val sha256: String, val width: Int?, val height: Int?, val format: String)

class IngestResult {
    val steps = ArrayList<RawStep>()
    val checks = ArrayList<RawCheck>()
    val frames = ArrayList<RawFrame>()
    val notes = ArrayList<String>()
    val skipped = ArrayList<String>()
    var complete = true
    var filesRead = 0
    var sessionTitle: String? = null
    var sessionStartedAt: String? = null
    var agent: String? = null
}

object InputAccess {
    /** Reads permission bits directly so a root process still reports chmod 000 inputs as unreadable. */
    fun ownerCanRead(p: Path): Boolean {
        return try {
            val perms = Files.getPosixFilePermissions(p, LinkOption.NOFOLLOW_LINKS)
            val dir = Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)
            if (dir) perms.contains(PosixFilePermission.OWNER_READ) && perms.contains(PosixFilePermission.OWNER_EXECUTE)
            else perms.contains(PosixFilePermission.OWNER_READ)
        } catch (e: UnsupportedOperationException) {
            Files.isReadable(p)
        } catch (e: java.io.IOException) {
            false
        }
    }
}

class Ingestor(private val options: RecordOptions) {

    fun ingest(inputRaw: String): IngestResult {
        if (SafeText.hasTraversalSegment(inputRaw)) throw InputException("input path contains a parent traversal segment")
        val input = Paths.get(inputRaw).toAbsolutePath().normalize()
        if (!Files.exists(input, LinkOption.NOFOLLOW_LINKS)) throw InputException("input path does not exist")
        if (Files.isSymbolicLink(input)) throw InputException("input path is a symbolic link, which is not followed")
        if (!InputAccess.ownerCanRead(input)) throw InputException("input path is not readable")
        val res = IngestResult()
        if (Files.isRegularFile(input, LinkOption.NOFOLLOW_LINKS)) {
            readFile(input, input.fileName.toString(), res)
        } else if (Files.isDirectory(input, LinkOption.NOFOLLOW_LINKS)) {
            walk(input, res)
        } else {
            throw InputException("input path is neither a regular file nor a directory")
        }
        return res
    }

    private fun walk(root: Path, res: IngestResult) {
        val files = ArrayList<Path>()
        Files.walkFileTree(root, object : SimpleFileVisitor<Path>() {
            override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                val depth = root.relativize(dir).nameCount.let { if (dir == root) 0 else it }
                if (dir != root && !InputAccess.ownerCanRead(dir)) {
                    res.complete = false
                    res.skipped.add(rel(root, dir) + " (unreadable directory)")
                    return FileVisitResult.SKIP_SUBTREE
                }
                if (depth > options.maxDepth) {
                    res.complete = false
                    res.skipped.add(rel(root, dir) + " (deeper than maxDepth " + options.maxDepth + ")")
                    return FileVisitResult.SKIP_SUBTREE
                }
                return FileVisitResult.CONTINUE
            }

            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                if (attrs.isSymbolicLink) {
                    res.complete = false
                    res.skipped.add(rel(root, file) + " (symbolic link not followed)")
                    return FileVisitResult.CONTINUE
                }
                if (!attrs.isRegularFile) {
                    res.complete = false
                    res.skipped.add(rel(root, file) + " (not a regular file)")
                    return FileVisitResult.CONTINUE
                }
                if (files.size >= options.maxFiles) {
                    res.complete = false
                    res.skipped.add(rel(root, file) + " (file cap " + options.maxFiles + " reached)")
                    return FileVisitResult.TERMINATE
                }
                files.add(file)
                return FileVisitResult.CONTINUE
            }

            override fun visitFileFailed(file: Path, exc: java.io.IOException): FileVisitResult {
                res.complete = false
                res.skipped.add(rel(root, file) + " (unreadable)")
                return FileVisitResult.CONTINUE
            }
        })
        files.sortBy { rel(root, it) }
        for (f in files) readFile(f, rel(root, f), res)
    }

    private fun rel(root: Path, p: Path): String = root.relativize(p).toString().replace('\\', '/')

    private fun readFile(p: Path, name: String, res: IngestResult) {
        if (!InputAccess.ownerCanRead(p)) {
            if (res.filesRead == 0 && res.steps.isEmpty() && Files.isRegularFile(p) && p.toAbsolutePath().normalize() == p.toAbsolutePath().normalize()) {
                // handled by caller for root; for children mark incomplete
            }
            res.complete = false
            res.skipped.add(name + " (unreadable)")
            return
        }
        val size = Files.size(p)
        if (size > options.maxFileBytes) {
            res.complete = false
            res.skipped.add(name + " (larger than maxFileBytes " + options.maxFileBytes + ")")
            return
        }
        val bytes = Files.readAllBytes(p)
        res.filesRead++
        val lower = name.lowercase()
        if (lower.endsWith(".png") || lower.endsWith(".jpg") || lower.endsWith(".jpeg")) {
            val info = ImageInfo.read(bytes)
            res.frames.add(RawFrame(name, bytes, SafeText.sha256Hex(bytes), info?.first, info?.second, info?.third ?: "unknown"))
            return
        }
        val text = decodeUtf8(bytes)
        if (text == null) {
            res.skipped.add(name + " (binary file ignored)")
            return
        }
        if (lower.endsWith("checks.json")) {
            parseChecks(text, name, res)
            return
        }
        if (lower.endsWith(".json")) {
            if (!parseSessionJson(text, name, res)) parseLines(text, name, res)
            return
        }
        if (lower.endsWith(".jsonl") || lower.endsWith(".ndjson")) {
            parseJsonLines(text, name, res)
            return
        }
        parseLines(text, name, res)
    }

    private fun decodeUtf8(bytes: ByteArray): String? {
        for (b in bytes) if (b.toInt() == 0) return null
        return try {
            Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString()
        } catch (e: Exception) {
            null
        }
    }

    private fun statusOf(raw: String?): String {
        val s = raw?.lowercase()?.trim() ?: return "info"
        return when (s) {
            "ok", "pass", "passed", "success", "succeeded", "done", "0" -> "ok"
            "fail", "failed", "error", "failure" -> "fail"
            "warn", "warning" -> "warn"
            "running", "start", "started" -> "running"
            "skip", "skipped" -> "skipped"
            else -> "info"
        }
    }

    private fun kindOf(raw: String?, action: String): String {
        if (raw != null && raw.isNotBlank()) return raw.lowercase().trim().take(32)
        val a = action.lowercase()
        return when {
            a.startsWith("prompt") || a.startsWith("user") -> "prompt"
            a.contains("pico-cli") -> "cli"
            a.startsWith("gradle") || a.contains("assemble") || a.contains("build") -> "build"
            a.startsWith("capture") || a.contains("screenshot") -> "capture"
            a.startsWith("check") || a.startsWith("test") -> "check"
            else -> "step"
        }
    }

    private fun stepFromObject(o: Json.Obj, name: String, line: Int): RawStep {
        fun str(vararg keys: String): String? {
            for (k in keys) {
                val v = o.fields[k] ?: continue
                if (v is Json.Str) return v.value
                if (v is Json.Num) return v.literal
            }
            return null
        }
        fun long(vararg keys: String): Long? {
            for (k in keys) {
                val v = o.fields[k] ?: continue
                val l = v.asLong()
                if (l != null) return l
            }
            return null
        }
        val action = str("action", "command", "cmd", "title", "event", "message") ?: "step"
        val detail = str("detail", "output", "text", "message", "summary") ?: ""
        return RawStep(
            ts = str("ts", "timestamp", "time"),
            elapsedMs = long("elapsedMs", "elapsed_ms", "durationMs", "duration_ms"),
            kind = kindOf(str("kind", "type"), action),
            action = action,
            detail = if (detail == action) "" else detail,
            status = statusOf(str("status", "result")),
            screenshot = str("screenshot", "frame", "image"),
            source = name,
            sourceLine = line
        )
    }

    private fun parseSessionJson(text: String, name: String, res: IngestResult): Boolean {
        val doc = try { Json.parse(text) } catch (e: Exception) { return false }
        val o = doc as? Json.Obj ?: run {
            val a = doc as? Json.Arr ?: return false
            for ((idx, it) in a.items.withIndex()) (it as? Json.Obj)?.let { ob -> res.steps.add(stepFromObject(ob, name, idx + 1)) }
            return true
        }
        o.fields["title"]?.asStr()?.let { if (res.sessionTitle == null) res.sessionTitle = it }
        o.fields["startedAt"]?.asStr()?.let { if (res.sessionStartedAt == null) res.sessionStartedAt = it }
        o.fields["agent"]?.asStr()?.let { if (res.agent == null) res.agent = it }
        val steps = o.fields["steps"] as? Json.Arr ?: o.fields["events"] as? Json.Arr
        if (steps != null) {
            for ((idx, it) in steps.items.withIndex()) (it as? Json.Obj)?.let { ob -> res.steps.add(stepFromObject(ob, name, idx + 1)) }
        }
        val checks = o.fields["checks"] as? Json.Arr
        if (checks != null) addChecks(checks, name, res)
        return steps != null || checks != null
    }

    private fun parseChecks(text: String, name: String, res: IngestResult) {
        val doc = try { Json.parse(text) } catch (e: Exception) { res.notes.add(name + " is not valid JSON"); return }
        val arr = (doc as? Json.Arr) ?: ((doc as? Json.Obj)?.fields?.get("checks") as? Json.Arr) ?: return
        addChecks(arr, name, res)
    }

    private fun addChecks(arr: Json.Arr, name: String, res: IngestResult) {
        for (it in arr.items) {
            val o = it as? Json.Obj ?: continue
            val n = o.fields["name"]?.asStr() ?: continue
            res.checks.add(RawCheck(n, statusOf(o.fields["status"]?.asStr()), o.fields["detail"]?.asStr() ?: "", name))
        }
    }

    private fun parseJsonLines(text: String, name: String, res: IngestResult) {
        val lines = LineIndex(text)
        var start = 0
        var lineNo = 1
        val n = text.length
        while (start <= n) {
            var end = start
            while (end < n && text[end] != '\n') end++
            val line = text.substring(start, end).trim()
            if (line.isNotEmpty()) {
                val doc = try { Json.parse(line) } catch (e: Exception) { null }
                val o = doc as? Json.Obj
                if (o != null) res.steps.add(stepFromObject(o, name, lineNo))
                else res.steps.add(plainStep(line, name, lineNo))
            }
            if (end >= n) break
            start = end + 1
            lineNo++
        }
        if (lines.lineCount < 0) res.notes.add("")
    }

    private fun parseLines(text: String, name: String, res: IngestResult) {
        var start = 0
        var lineNo = 1
        val n = text.length
        while (start < n) {
            var end = start
            while (end < n && text[end] != '\n') end++
            var line = text.substring(start, end)
            if (line.endsWith("\r")) line = line.dropLast(1)
            if (line.isNotBlank()) res.steps.add(plainStep(line, name, lineNo))
            start = end + 1
            lineNo++
        }
    }

    /**
     * Plain log line. Optional leading ISO timestamp, optional "elapsed=<n>ms", optional "[status]" tag.
     * Parsed with linear scans, no regular expressions.
     */
    private fun plainStep(line: String, name: String, lineNo: Int): RawStep {
        var rest = line.trim()
        var ts: String? = null
        if (rest.length >= 20 && rest[4] == '-' && rest[7] == '-' && (rest[10] == 'T' || rest[10] == ' ')) {
            var k = 10
            while (k < rest.length && rest[k] != ' ' && rest[k] != '\t') k++
            ts = rest.substring(0, k)
            rest = rest.substring(k).trim()
        }
        var elapsed: Long? = null
        val marker = "elapsed="
        if (rest.startsWith(marker)) {
            var k = marker.length
            val ds = k
            while (k < rest.length && rest[k] in '0'..'9') k++
            if (k > ds) {
                elapsed = rest.substring(ds, k).toLongOrNull()
                if (rest.startsWith("ms", k)) k += 2
                rest = rest.substring(k).trim()
            }
        }
        var status = "info"
        if (rest.startsWith("[")) {
            val close = rest.indexOf(']')
            if (close in 2..12) {
                status = statusOf(rest.substring(1, close))
                rest = rest.substring(close + 1).trim()
            }
        }
        if (status == "info") {
            val l = rest.lowercase()
            status = when {
                l.contains(" failed") || l.startsWith("error") || l.contains("failure") || l.contains("build failed") -> "fail"
                l.contains("warning") -> "warn"
                l.contains("success") || l.contains("passed") || l.contains("build successful") || l.startsWith("ok ") -> "ok"
                else -> "info"
            }
        }
        return RawStep(ts, elapsed, kindOf(null, rest), rest, "", status, null, name, lineNo)
    }
}

object ImageInfo {
    /** Returns width, height and format for PNG and JPEG by reading headers only. */
    fun read(b: ByteArray): Triple<Int, Int, String>? {
        if (b.size >= 24 && b[0] == 0x89.toByte() && b[1] == 'P'.code.toByte() && b[2] == 'N'.code.toByte() && b[3] == 'G'.code.toByte()) {
            val w = be32(b, 16)
            val h = be32(b, 20)
            return Triple(w, h, "png")
        }
        if (b.size >= 4 && b[0] == 0xFF.toByte() && b[1] == 0xD8.toByte()) {
            var i = 2
            while (i + 9 < b.size) {
                if (b[i] != 0xFF.toByte()) { i++; continue }
                val marker = b[i + 1].toInt() and 0xff
                if (marker == 0xD8 || marker == 0x01 || marker in 0xD0..0xD7) { i += 2; continue }
                val len = ((b[i + 2].toInt() and 0xff) shl 8) or (b[i + 3].toInt() and 0xff)
                if (marker in 0xC0..0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC) {
                    val h = ((b[i + 5].toInt() and 0xff) shl 8) or (b[i + 6].toInt() and 0xff)
                    val w = ((b[i + 7].toInt() and 0xff) shl 8) or (b[i + 8].toInt() and 0xff)
                    return Triple(w, h, "jpeg")
                }
                if (len < 2) return null
                i += 2 + len
            }
        }
        return null
    }

    private fun be32(b: ByteArray, o: Int): Int =
        ((b[o].toInt() and 0xff) shl 24) or ((b[o + 1].toInt() and 0xff) shl 16) or ((b[o + 2].toInt() and 0xff) shl 8) or (b[o + 3].toInt() and 0xff)
}
