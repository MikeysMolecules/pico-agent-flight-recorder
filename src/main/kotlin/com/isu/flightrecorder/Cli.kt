package com.isu.flightrecorder

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Paths

/**
 * Command line entry point.
 *
 * Exit codes:
 *   0  success, or verify passed
 *   1  verify failed (tampering, missing file, or residual secret pattern)
 *   2  usage error, or an input or bundle path that does not exist, is unreadable, or traverses upward
 *   3  record finished, but the scan was incomplete (some entries were skipped or unreadable)
 */
object Cli {
    /** Largest scene.json that scene will read. */
    const val MAX_SCENE_BYTES = 64_000_000L

    @JvmStatic
    fun main(args: Array<String>) {
        val code = run(args.toList(), System.out, System.err)
        kotlin.system.exitProcess(code)
    }

    fun run(args: List<String>, out: java.io.PrintStream, err: java.io.PrintStream): Int {
        val t0 = System.nanoTime()
        fun e(s: String) = SafeText.escapeControls(s, allowLayout = true)
        if (args.isEmpty() || args[0] == "help" || args[0] == "--help") {
            out.println(usage())
            return if (args.isEmpty()) 2 else 0
        }
        return try {
            when (args[0]) {
                "record" -> {
                    if (args.size < 2) { err.println("record needs an input path"); return 2 }
                    var outDir: String? = null
                    var optionsText: String? = null
                    var i = 2
                    while (i < args.size) {
                        when (args[i]) {
                            "--out" -> { if (i + 1 >= args.size) { err.println("--out needs a directory"); return 2 }; outDir = args[i + 1]; i += 2 }
                            "--options" -> { if (i + 1 >= args.size) { err.println("--options needs JSON"); return 2 }; optionsText = args[i + 1]; i += 2 }
                            else -> { err.println("unknown argument " + e(args[i])); return 2 }
                        }
                    }
                    val input = args[1]
                    val target = outDir ?: (input.trimEnd('/') + ".flightbundle")
                    // PAFR-11: invalid --options is a usage error, never a silent fallback to defaults.
                    val optionsJson: Json? = if (optionsText == null) null else {
                        val parsed = try { Json.parse(optionsText) } catch (ex: Exception) { err.println("error: --options is not valid JSON"); return 2 }
                        if (parsed !is Json.Obj) { err.println("error: --options must be a JSON object"); return 2 }
                        parsed
                    }
                    val options = RecordOptions.fromJson(optionsJson)
                    val r = FlightRecorder().record(input, target, options)
                    out.println("bundle: " + e(r.bundleDir.toString()))
                    out.println("bundleSha256: " + r.bundleSha256)
                    out.println("steps: " + r.steps + "  frames: " + r.frames + "  checks: " + r.checks)
                    out.println("redactions: " + r.redactions)
                    out.println("complete: " + r.complete)
                    out.println("elapsed_ms: " + r.elapsedMs)
                    // PAFR-01: an incomplete recording never reports success.
                    if (r.complete) 0 else 3
                }
                "verify" -> {
                    if (args.size < 2) { err.println("verify needs a bundle directory"); return 2 }
                    val json = args.contains("--json")
                    val v = FlightRecorder().verify(args[1])
                    if (json) {
                        val doc = Json.obj(
                            "ok" to Json.of(v.ok),
                            "exitCode" to Json.of(v.exitCode),
                            "bundleSha256" to Json.of(v.bundleSha256),
                            "expectedSha256" to Json.of(v.expectedSha256),
                            "residualCount" to Json.of(v.residual.size),
                            "residual" to Json.arr(v.residual.map { Json.of(it) }),
                            "problems" to Json.arr(v.problems.map { Json.of(it) }),
                            "complete" to Json.of(v.complete),
                            "elapsedMs" to Json.of(v.elapsedMs)
                        )
                        out.print(Json.pretty(doc))
                    } else {
                        out.println(if (v.ok) "VERIFY PASS" else "VERIFY FAIL")
                        out.println("bundleSha256: " + (v.bundleSha256 ?: "none"))
                        out.println("residual secret patterns: " + v.residual.size)
                        for (r in v.residual.take(50)) out.println("  residual: " + e(r))
                        for (p in v.problems.take(50)) out.println("  problem: " + e(p))
                        out.println("complete: " + v.complete)
                        out.println("elapsed_ms: " + v.elapsedMs)
                    }
                    v.exitCode
                }
                "scene" -> {
                    if (args.size < 2) { err.println("scene needs a bundle directory"); return 2 }
                    // PAFR-07: scene applies the same bundle checks as verify.
                    val bundleArg = args[1]
                    if (SafeText.hasTraversalSegment(bundleArg)) { err.println("error: bundle path contains a parent traversal segment"); return 2 }
                    val bundleDir = Paths.get(bundleArg).toAbsolutePath().normalize()
                    if (Files.isSymbolicLink(bundleDir)) { err.println("error: bundle path is a symbolic link, which is not followed"); return 2 }
                    val p = bundleDir.resolve("scene.json")
                    if (Files.isSymbolicLink(p)) { err.println("error: scene.json is a symbolic link, which is not followed"); return 2 }
                    if (!Files.isRegularFile(p, java.nio.file.LinkOption.NOFOLLOW_LINKS) || !InputAccess.ownerCanRead(p)) { err.println("scene.json is missing or unreadable"); return 2 }
                    if (Files.size(p) > MAX_SCENE_BYTES) { err.println("error: scene.json is larger than " + MAX_SCENE_BYTES + " bytes"); return 2 }
                    val v = FlightRecorder().verify(bundleArg)
                    if (!v.ok) {
                        err.println("error: bundle failed verification, refusing to show scene")
                        for (pr in v.problems.take(50)) err.println("  problem: " + e(pr))
                        for (rs in v.residual.take(50)) err.println("  residual: " + e(rs))
                        if (!v.complete) err.println("  problem: bundle is marked incomplete")
                        return if (v.exitCode == 2) 2 else 1
                    }
                    val scene = Json.parse(String(Files.readAllBytes(p), StandardCharsets.UTF_8))
                    out.println(JvmSpatialSceneAdapter().bind(scene))
                    if (args.contains("--json")) out.print(Json.pretty(scene))
                    out.println("elapsed_ms: " + (System.nanoTime() - t0) / 1_000_000)
                    0
                }
                else -> { err.println("unknown command " + e(args[0])); err.println(usage()); 2 }
            }
        } catch (ex: InputException) {
            err.println("error: " + e(ex.message ?: "input error"))
            ex.exitCode
        } catch (ex: IllegalArgumentException) {
            err.println("error: " + e(ex.message ?: "invalid argument"))
            2
        } catch (ex: java.nio.file.AccessDeniedException) {
            err.println("error: access denied")
            2
        } catch (ex: java.io.IOException) {
            err.println("error: " + e(ex.javaClass.simpleName))
            2
        }
    }

    private fun usage(): String = """
        Agent Flight Recorder
        Usage:
          flight-recorder record <session file or directory> [--out <bundle directory>] [--options <json>]
          flight-recorder verify <bundle directory> [--json]
          flight-recorder scene <bundle directory> [--json]
        Exit codes: 0 success, 1 verify failed, 2 usage error or unreadable input, 3 record incomplete
    """.trimIndent()
}
