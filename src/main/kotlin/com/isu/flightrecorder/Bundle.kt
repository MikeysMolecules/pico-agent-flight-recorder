package com.isu.flightrecorder

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.Paths

const val BUNDLE_FORMAT = "pico-agent-flight-recorder-bundle-v1"

data class RecordOutcome(val bundleDir: Path, val bundleSha256: String, val steps: Int, val frames: Int, val checks: Int, val redactions: Int, val complete: Boolean, val elapsedMs: Long)

data class VerifyOutcome(
    val ok: Boolean,
    val exitCode: Int,
    val bundleSha256: String?,
    val expectedSha256: String?,
    val residual: List<String>,
    val problems: List<String>,
    val complete: Boolean,
    val elapsedMs: Long
)

class FlightRecorder(private val scrubber: Scrubber = Scrubber(Scrubber.secretValuesFromEnvironment())) {

    fun record(input: String, outDir: String, options: RecordOptions = RecordOptions()): RecordOutcome {
        val t0 = System.nanoTime()
        if (SafeText.hasTraversalSegment(outDir)) throw InputException("output path contains a parent traversal segment")
        val ing = Ingestor(options).ingest(input)
        if (Files.isRegularFile(Paths.get(input)) && !InputAccess.ownerCanRead(Paths.get(input))) throw InputException("input path is not readable")
        val out = Paths.get(outDir).toAbsolutePath().normalize()
        if (Files.isSymbolicLink(out)) throw InputException("output path is a symbolic link, refusing to write through it")
        if (Files.exists(out, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(out, LinkOption.NOFOLLOW_LINKS)) throw InputException("output path exists and is not a directory")
        Files.createDirectories(out)
        val framesDir = out.resolve("frames")
        // PAFR-04: never write through a planted symbolic link, and keep frames inside the output folder.
        if (Files.isSymbolicLink(framesDir)) throw InputException("frames directory is a symbolic link, refusing to write through it")
        if (Files.exists(framesDir, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(framesDir, LinkOption.NOFOLLOW_LINKS)) throw InputException("frames path exists and is not a directory")
        for (name in listOf("session.json", "scene.json", "scrub_audit.json", "manifest.json")) refuseSymlinkTarget(out.resolve(name))
        Files.createDirectories(framesDir)
        if (Files.isSymbolicLink(framesDir)) throw InputException("frames directory is a symbolic link, refusing to write through it")
        val realOut = out.toRealPath()
        val realFrames = framesDir.toRealPath()
        if (realFrames == realOut || !realFrames.startsWith(realOut)) throw InputException("frames directory resolves outside the output directory")
        Files.list(framesDir).use { st -> st.forEach { child -> refuseSymlinkTarget(child) } }

        val counts = LinkedHashMap<String, Int>()
        var redactions = 0
        fun clean(s: String?): String? {
            if (s == null) return null
            val r = scrubber.scrub(s)
            for ((k, v) in r.counts) counts[k] = (counts[k] ?: 0) + v
            redactions += r.total
            return r.text
        }

        // Frames: scrub names, scan bytes for embedded text secrets.
        data class FrameOut(val id: String, val file: String, val sha256: String, val w: Int?, val h: Int?, val format: String, val bytes: ByteArray, val originalName: String, val embedded: Int)
        val frameOut = ArrayList<FrameOut>()
        val sortedFrames = ing.frames.sortedBy { it.name }
        for ((idx, f) in sortedFrames.withIndex()) {
            val latin = String(f.bytes, StandardCharsets.ISO_8859_1)
            val embedded = scrubber.residualFindings(latin)
            val id = "frame-" + (idx + 1).toString().padStart(3, '0')
            val ext = when (f.format) { "png" -> ".png"; "jpeg" -> ".jpg"; else -> ".bin" }
            val target = if (embedded.isEmpty()) f.bytes else placeholderPng()
            val fileName = id + if (embedded.isEmpty()) ext else ".png"
            writeBundleFile(framesDir.resolve(fileName), target)
            if (embedded.isNotEmpty()) {
                redactions += embedded.size
                counts["image_embedded_text"] = (counts["image_embedded_text"] ?: 0) + embedded.size
            }
            frameOut.add(FrameOut(id, "frames/" + fileName, SafeText.sha256Hex(target), if (embedded.isEmpty()) f.width else 1, if (embedded.isEmpty()) f.height else 1, if (embedded.isEmpty()) f.format else "png", target, f.name, embedded.size))
        }

        // Steps in chronological order: by timestamp when all steps have one, otherwise by source and line.
        val steps = ing.steps.toList()
        val ordered = if (steps.isNotEmpty() && steps.all { it.ts != null }) steps.sortedWith(compareBy<RawStep> { it.ts }.thenBy { it.source }.thenBy { it.sourceLine }) else steps

        val stepArr = ArrayList<Json>()
        val stepFrame = HashMap<Int, String>()
        for ((i, s) in ordered.withIndex()) {
            val shot = s.screenshot
            var frameId: String? = null
            if (shot != null) {
                val base = shot.substringAfterLast('/').substringAfterLast('\\')
                frameId = frameOut.firstOrNull { it.originalName.substringAfterLast('/') == base }?.id
            }
            if (frameId != null) stepFrame[i] = frameId
            stepArr.add(Json.obj(
                "index" to Json.of(i + 1),
                "ts" to Json.of(clean(s.ts)),
                "elapsedMs" to (s.elapsedMs?.let { Json.of(it) } ?: Json.Null),
                "kind" to Json.of(clean(s.kind)),
                "action" to Json.of(clean(s.action)),
                "detail" to Json.of(clean(s.detail)),
                "status" to Json.of(s.status),
                "frame" to Json.of(frameId),
                "source" to Json.of(clean(s.source)),
                "sourceLine" to Json.of(s.sourceLine)
            ))
        }

        // Frame diff metadata against the previous frame in name order.
        val framesArr = ArrayList<Json>()
        for ((i, f) in frameOut.withIndex()) {
            val prev = if (i > 0) frameOut[i - 1] else null
            val diff: Json = if (prev == null) Json.Null else {
                val same = prev.sha256 == f.sha256
                val sameLen = prev.bytes.size == f.bytes.size
                var differing: Json = Json.Null
                if (sameLen) {
                    var d = 0
                    for (k in f.bytes.indices) if (f.bytes[k] != prev.bytes[k]) d++
                    differing = Json.of(d)
                }
                Json.obj(
                    "previousFrame" to Json.of(prev.id),
                    "identical" to Json.of(same),
                    "sameByteLength" to Json.of(sameLen),
                    "differingBytes" to differing,
                    "byteLengthDelta" to Json.of(f.bytes.size - prev.bytes.size),
                    "method" to Json.of("byte comparison of stored files, not a pixel decode")
                )
            }
            val linked = ArrayList<Json>()
            for ((si, fid) in stepFrame) if (fid == f.id) linked.add(Json.of(si + 1))
            framesArr.add(Json.obj(
                "id" to Json.of(f.id),
                "file" to Json.of(f.file),
                "label" to Json.of(clean(f.originalName.substringAfterLast('/'))),
                "sha256" to Json.of(f.sha256),
                "bytes" to Json.of(f.bytes.size),
                "width" to (f.w?.let { Json.of(it) } ?: Json.Null),
                "height" to (f.h?.let { Json.of(it) } ?: Json.Null),
                "format" to Json.of(f.format),
                "replacedForEmbeddedSecret" to Json.of(f.embedded > 0),
                "linkedSteps" to Json.arr(linked.sortedBy { (it as Json.Num).literal.toInt() }),
                "diffFromPrevious" to diff
            ))
        }

        // Checks.
        val checksArr = ArrayList<Json>()
        for (c in ing.checks) {
            checksArr.add(Json.obj("name" to Json.of(clean(c.name)), "status" to Json.of(c.status), "detail" to Json.of(clean(c.detail))))
        }
        val session = Json.obj(
            "format" to Json.of(BUNDLE_FORMAT),
            "title" to Json.of(clean(options.title ?: ing.sessionTitle ?: "Agent build session")),
            "agent" to Json.of(clean(ing.agent)),
            "startedAt" to Json.of(clean(ing.sessionStartedAt)),
            "complete" to Json.of(ing.complete),
            "filesRead" to Json.of(ing.filesRead),
            "skipped" to Json.arr(ing.skipped.map { Json.of(clean(it)) }),
            "steps" to Json.arr(stepArr),
            "frames" to Json.arr(framesArr),
            "checks" to Json.arr(checksArr)
        )
        val sessionText = Json.canonical(session)
        writeBundleFile(out.resolve("session.json"), sessionText.toByteArray(StandardCharsets.UTF_8))

        val scene = SpatialScene.build(session)
        writeBundleFile(out.resolve("scene.json"), Json.canonical(scene).toByteArray(StandardCharsets.UTF_8))

        // Scrub audit: rescan every written text file and frame for residual patterns.
        val residual = ArrayList<String>()
        residual.addAll(scrubber.residualFindings(sessionText).map { "session.json line " + it.line + " " + it.category })
        residual.addAll(scrubber.residualFindings(Json.canonical(scene)).map { "scene.json line " + it.line + " " + it.category })
        for (f in frameOut) {
            val stored = Files.readAllBytes(framesDir.resolve(f.file.substringAfterLast('/')))
            residual.addAll(scrubber.residualFindings(String(stored, StandardCharsets.ISO_8859_1)).map { f.file + " embedded " + it.category })
        }
        val audit = Json.obj(
            "redactions" to Json.of(redactions),
            "byCategory" to Json.Obj(LinkedHashMap(counts.mapValues { Json.of(it.value) })),
            "residualFindings" to Json.of(residual.size),
            "badge" to Json.of(if (residual.isEmpty()) "PASS" else "FAIL"),
            "envSecretValuesLoaded" to Json.of(Scrubber.secretValuesFromEnvironment().size)
        )
        writeBundleFile(out.resolve("scrub_audit.json"), Json.canonical(audit).toByteArray(StandardCharsets.UTF_8))

        // Manifest with file hashes and bundle hash.
        val fileEntries = ArrayList<Pair<String, String>>()
        Files.walk(out).use { stream ->
            stream.filter { Files.isRegularFile(it, LinkOption.NOFOLLOW_LINKS) }.forEach { p ->
                val r = out.relativize(p).toString().replace('\\', '/')
                if (r != "manifest.json") fileEntries.add(r to SafeText.sha256Hex(Files.readAllBytes(p)))
            }
        }
        fileEntries.sortBy { it.first }
        // PAFR-03: the completeness claim is part of the sealed bundle hash.
        val bundleHash = computeBundleHash(fileEntries, ing.complete)
        val manifest = Json.obj(
            "format" to Json.of(BUNDLE_FORMAT),
            "bundleSha256" to Json.of(bundleHash),
            "complete" to Json.of(ing.complete),
            "files" to Json.arr(fileEntries.map { Json.obj("path" to Json.of(it.first), "sha256" to Json.of(it.second)) })
        )
        writeBundleFile(out.resolve("manifest.json"), Json.pretty(manifest).toByteArray(StandardCharsets.UTF_8))
        val elapsed = (System.nanoTime() - t0) / 1_000_000
        return RecordOutcome(out, bundleHash, ordered.size, frameOut.size, ing.checks.size, redactions, ing.complete, elapsed)
    }

    fun verify(bundleDir: String): VerifyOutcome {
        val t0 = System.nanoTime()
        fun done(ok: Boolean, code: Int, hash: String?, expected: String?, residual: List<String>, problems: List<String>, complete: Boolean) =
            VerifyOutcome(ok, code, hash, expected, residual, problems, complete, (System.nanoTime() - t0) / 1_000_000)
        if (SafeText.hasTraversalSegment(bundleDir)) return done(false, 2, null, null, emptyList(), listOf("bundle path contains a parent traversal segment"), false)
        val dir = Paths.get(bundleDir).toAbsolutePath().normalize()
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return done(false, 2, null, null, emptyList(), listOf("bundle path is not a directory"), false)
        if (!InputAccess.ownerCanRead(dir)) return done(false, 2, null, null, emptyList(), listOf("bundle path is not readable"), false)
        val manifestPath = dir.resolve("manifest.json")
        if (!Files.isRegularFile(manifestPath, LinkOption.NOFOLLOW_LINKS) || !InputAccess.ownerCanRead(manifestPath)) return done(false, 2, null, null, emptyList(), listOf("manifest.json is missing or unreadable"), false)
        val problems = ArrayList<String>()
        var complete = true
        val manifest = try { Json.parse(String(Files.readAllBytes(manifestPath), StandardCharsets.UTF_8)) } catch (e: Exception) {
            return done(false, 1, null, null, emptyList(), listOf("manifest.json is not valid JSON"), false)
        }
        if (manifest.get("format")?.asStr() != BUNDLE_FORMAT) problems.add("manifest format is not " + BUNDLE_FORMAT)
        val expected = manifest.get("bundleSha256")?.asStr()
        complete = (manifest.get("complete") as? Json.Bool)?.value ?: false
        val listed = LinkedHashMap<String, String>()
        (manifest.get("files") as? Json.Arr)?.items?.forEach { e ->
            val p = e.get("path")?.asStr()
            val h = e.get("sha256")?.asStr()
            if (p == null || h == null) { problems.add("manifest file entry is malformed"); return@forEach }
            if (SafeText.hasTraversalSegment(p) || p.startsWith("/") || p.contains('\\')) { problems.add("manifest lists an unsafe path"); return@forEach }
            listed[p] = h
        }
        val actual = ArrayList<Pair<String, String>>()
        val residual = ArrayList<String>()
        var visited = 0
        var limitReported = false
        Files.walk(dir).use { stream ->
            stream.forEach { p ->
                if (p == dir) return@forEach
                visited++
                if (visited > 10_000) {
                    // PAFR-02: entries past the limit are never hashed or scanned, so verification fails.
                    if (complete || !limitReported) { problems.add("bundle has more than 10000 entries, verification incomplete"); limitReported = true }
                    complete = false
                    return@forEach
                }
                val r = dir.relativize(p).toString().replace('\\', '/')
                if (Files.isSymbolicLink(p)) { problems.add("symbolic link inside bundle: " + r); return@forEach }
                if (!Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) return@forEach
                if (r == "manifest.json") return@forEach
                if (!InputAccess.ownerCanRead(p)) { complete = false; problems.add("unreadable bundle file: " + r); return@forEach }
                val bytes = Files.readAllBytes(p)
                actual.add(r to SafeText.sha256Hex(bytes))
                val text = String(bytes, StandardCharsets.ISO_8859_1)
                for (f in scrubber.residualFindings(text)) residual.add(r + " offset " + f.start + " " + f.category)
                if (!listed.containsKey(r)) problems.add("file not listed in manifest: " + r)
            }
        }
        actual.sortBy { it.first }
        for ((p, h) in listed) {
            val a = actual.firstOrNull { it.first == p }
            if (a == null) problems.add("listed file missing: " + p)
            else if (a.second != h) problems.add("hash mismatch: " + p)
        }
        // PAFR-03: cross-check the unhashed manifest complete value against the hashed session.json.
        val sessionPath = dir.resolve("session.json")
        if (!Files.isRegularFile(sessionPath, LinkOption.NOFOLLOW_LINKS)) {
            problems.add("session.json is missing, cannot confirm complete")
        } else if (InputAccess.ownerCanRead(sessionPath)) {
            val sessionComplete: Boolean? = try {
                (Json.parse(String(Files.readAllBytes(sessionPath), StandardCharsets.UTF_8)).get("complete") as? Json.Bool)?.value
            } catch (e: Exception) { null }
            if (sessionComplete == null) problems.add("session.json does not record a complete value")
            else if (sessionComplete != complete) problems.add("manifest complete does not match session.json complete")
        }
        val computed = computeBundleHash(actual, complete)
        if (expected == null || expected != computed) problems.add("bundle hash mismatch")
        // PAFR-02: an incomplete bundle never verifies as ok.
        if (!complete) problems.add("bundle is incomplete")
        val ok = problems.isEmpty() && residual.isEmpty() && complete
        return done(ok, if (ok) 0 else 1, computed, expected, residual, problems, complete)
    }

    /** PAFR-04: refuse a write target that is a symbolic link or not a regular file. */
    private fun refuseSymlinkTarget(p: Path) {
        if (Files.isSymbolicLink(p)) throw InputException(p.fileName.toString() + " in the output directory is a symbolic link, refusing to write through it")
        if (Files.exists(p, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS) && !Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) throw InputException(p.fileName.toString() + " in the output directory is not a regular file")
    }

    private fun writeBundleFile(p: Path, bytes: ByteArray) {
        refuseSymlinkTarget(p)
        if (Files.exists(p, LinkOption.NOFOLLOW_LINKS) && !Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) throw InputException(p.fileName.toString() + " in the output directory is not a regular file")
        Files.write(p, bytes)
    }

    companion object {
        fun computeBundleHash(entries: List<Pair<String, String>>, complete: Boolean): String {
            val sb = StringBuilder()
            sb.append(BUNDLE_FORMAT).append('\n')
            sb.append("complete").append('\u0000').append(if (complete) "true" else "false").append('\n')
            for ((p, h) in entries.sortedBy { it.first }) sb.append(p).append('\u0000').append(h).append('\n')
            return SafeText.sha256Hex(sb.toString().toByteArray(StandardCharsets.UTF_8))
        }

        /** A 1 by 1 transparent PNG used to replace a frame whose bytes carried secret shaped text. */
        fun placeholderPng(): ByteArray {
            val b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
            return java.util.Base64.getDecoder().decode(b64)
        }
    }
}
