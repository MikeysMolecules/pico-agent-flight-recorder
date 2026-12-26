package com.isu.flightrecorder

import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermission

/**
 * Self contained test suite. Run with: java -cp <classes> com.isu.flightrecorder.TestMainKt [fixtureDir]
 * Prints one line per test and a summary. Exit 0 when all pass, 1 otherwise.
 */
private var passed = 0
private var failed = 0
private val failures = ArrayList<String>()
private val timings = LinkedHashMap<String, Long>()

private fun check(name: String, cond: Boolean, detail: String = "") {
    if (cond) { passed++; println("PASS " + name) } else { failed++; failures.add(name + " " + detail); println("FAIL " + name + " " + detail) }
}

private fun scrub(s: String, env: List<String> = emptyList()) = Scrubber(env).scrub(s)

private fun noLeak(name: String, input: String, secrets: List<String>, env: List<String> = emptyList()) {
    val r = scrub(input, env)
    val leaked = secrets.filter { r.text.contains(it) }
    val residual = Scrubber(env).residualFindings(r.text)
    check(name, leaked.isEmpty() && residual.isEmpty() && r.total > 0, "leaked=" + leaked.size + " residual=" + residual.size + " redactions=" + r.total)
}

// Synthetic values assembled at runtime so no token shaped literal sits in the repository.
private fun rep(c: String, n: Int) = c.repeat(n)
private val fakeGithub = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
private val fakeAws = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
private val fakeStripe = "sk" + "_live_" + "51H8xYzAbCdEfGhIjKlMnOpQr"
private val fakeTwilioSk = "SK" + "0123456789abcdef0123456789abcdef"
private val fakeTwilioAc = "AC" + "fedcba9876543210fedcba9876543210"
private val fakeOpenAi = "sk" + "-" + "proj" + "-" + "abc123DEF456ghi789JKL012mno345"
private val fakeZoho = "1000." + rep("a1b2c3d4", 4) + "." + rep("f9e8d7c6", 4)
private val fakeJwt = "ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
private val fakeNebius = "nebius" + "_" + "AbCdEf123456GhIjKlMnOp"
private val fakePico = "pico" + "_" + "tok99887766554433221100"
private val fakeSlack = "xo" + "xb-" + "123456789012-abcdefghijkl"

fun main(args: Array<String>) {
    val t0 = System.nanoTime()
    val fixtures = Paths.get(if (args.isNotEmpty()) args[0] else "fixtures")
    val tmp = Files.createTempDirectory("afr-test")

    // JSON
    run {
        val doc = Json.parse("""{"b":[1,2.5,"x\n"],"a":{"z":true,"y":null}}""")
        check("json parses nested document", doc.get("b")?.asArr()?.items?.size == 3)
        check("json canonical sorts keys", Json.canonical(doc) == """{"a":{"y":null,"z":true},"b":[1,2.5,"x\n"]}""", Json.canonical(doc))
        var threw = false
        try { Json.parse("{\"a\":}") } catch (e: JsonException) { threw = true }
        check("json rejects malformed input", threw)
        threw = false
        try { Json.parse("[".repeat(5000) + "]".repeat(5000)) } catch (e: JsonException) { threw = true } catch (e: StackOverflowError) { threw = false }
        check("json depth cap avoids stack overflow", threw)
        val ctrl = Json.canonical(Json.Str("a\u001b[31mb"))
        check("json writer escapes control characters", !ctrl.contains("\u001b") && ctrl.contains("\\u001b"), ctrl)
    }

    // Line index
    run {
        val text = "a\nbb\n\nccc\nd"
        val li = LineIndex(text)
        check("line index maps offsets", li.lineOf(0) == 1 && li.lineOf(2) == 2 && li.lineOf(5) == 3 && li.lineOf(6) == 4 && li.lineOf(10) == 5)
    }

    // Secret scrubbing
    noLeak("scrubs github token", "token from gh cli " + fakeGithub, listOf(fakeGithub))
    noLeak("scrubs aws access key", "aws id " + fakeAws + " end", listOf(fakeAws))
    noLeak("scrubs stripe key", "stripe " + fakeStripe, listOf(fakeStripe))
    noLeak("scrubs twilio api key and account sid", "twilio " + fakeTwilioSk + " " + fakeTwilioAc, listOf(fakeTwilioSk, fakeTwilioAc))
    noLeak("scrubs openai style key", "model key " + fakeOpenAi, listOf(fakeOpenAi))
    noLeak("scrubs zoho token", "zoho " + fakeZoho, listOf(fakeZoho))
    noLeak("scrubs jwt", "jwt " + fakeJwt, listOf(fakeJwt))
    noLeak("scrubs nebius prefixed key", "nebius " + fakeNebius, listOf(fakeNebius))
    noLeak("scrubs pico prefixed token", "pico " + fakePico, listOf(fakePico))
    noLeak("scrubs slack token", "slack " + fakeSlack, listOf(fakeSlack))
    noLeak("scrubs bearer header", "Authorization: Bearer abcdef1234567890XYZ", listOf("abcdef1234567890XYZ"))
    noLeak("scrubs basic authorization", "authorization: Basic dXNlcjpwYXNzd29yZA==", listOf("dXNlcjpwYXNzd29yZA=="))
    noLeak("scrubs cookie header", "Cookie: sessionid=abc123def456; theme=dark", listOf("abc123def456"))
    noLeak("scrubs x api key header", "X-API-Key: 9f8e7d6c5b4a3210", listOf("9f8e7d6c5b4a3210"))
    noLeak("scrubs json authorization header", """{"Authorization": "Bearer zyxwvutsrq987654"}""", listOf("zyxwvutsrq987654"))
    noLeak("scrubs email", "contact builder at someone.name+tag@example.org now", listOf("someone.name+tag@example.org"))
    noLeak("scrubs dashed phone", "call 415-555-0142 today", listOf("415-555-0142"))
    noLeak("scrubs parenthesized phone", "call (415) 555-0142 today", listOf("555-0142"))
    noLeak("scrubs international phone", "call +44 20 7946 0958 today", listOf("7946 0958"))
    noLeak("scrubs dotted phone", "call 415.555.0142 today", listOf("415.555.0142"))
    noLeak("scrubs mac home path user", "built in /Users/janedoe/Projects/app", listOf("janedoe"))
    noLeak("scrubs linux home path user", "built in /home/buildbot/work/app", listOf("buildbot"))
    noLeak("scrubs windows home path user", "built in C:\\Users\\janedoe\\app", listOf("janedoe"))
    run {
        val a = scrub("built in /Users/janedoe/Projects/app and /home/buildbot/work/app and C:\\Users\\janedoe\\AppData\\x").text
        check("redacts full home paths, not only the user name", !a.contains("/Users/") && !a.contains("/home/") && !a.contains("Projects") && !a.contains("AppData") && !a.contains("Users\\") && a.split("[REDACTED:home_path]").size == 4, a)
        val b = scrub("see (/home/bob/a.txt), then /Users/amy/b.md. done").text
        check("home path redaction keeps surrounding punctuation", b == "see ([REDACTED:home_path]), then [REDACTED:home_path]. done", b)
        val c = scrub("plain /home/ directory and /Users/ alone").text
        check("bare home roots without a user are left alone", c == "plain /home/ directory and /Users/ alone", c)
    }
    noLeak("scrubs password assignment", "db password=hunter2secretvalue", listOf("hunter2secretvalue"))
    noLeak("scrubs json api key assignment", """{"api_key": "abc123def456ghi789"}""", listOf("abc123def456ghi789"))
    noLeak("scrubs url credentials", "clone https://user:s3cr3tpass@example.com/repo.git", listOf("s3cr3tpass"))
    noLeak("scrubs env secret value", "the value is envSecretValue123 ok", listOf("envSecretValue123"), listOf("envSecretValue123"))
    run {
        val pk = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0BAQEF\n-----END " + "PRIVATE KEY-----"
        noLeak("scrubs private key block", "key:\n" + pk + "\nend", listOf("MIIEvQIBADANBg", "kqhkiG9w0BAQEF"))
    }

    // Must keep benign content
    run {
        val benign = "2026-12-26T03:11:00Z elapsed=1234ms step 12 of 40 built pico-cli project create at ./app version 1.2.3 id 1234567890123"
        val r = scrub(benign)
        check("keeps timestamps, elapsed ms, versions and plain ids", r.text == benign, r.text)
        val r2 = scrub("sha256 fad88af63e025b9862eb253d954eec17dfff6b48c7914de7c6df2d0d7234db4e")
        check("keeps sha256 digests", r2.total == 0, r2.text)
        val once = scrub("mail a@example.com").text
        val twice = scrub(once).text
        check("scrubbing is idempotent", once == twice && once.contains("[REDACTED:email]"), twice)
    }

    // Hostile inputs and timing (linear behavior)
    run {
        val cases = linkedMapOf(
            "spaces after from" to "from" + " ".repeat(150_000) + "x",
            "authorization spaces" to "authorization" + " ".repeat(150_000),
            "at signs" to "@".repeat(200_000),
            "email local chars" to "a.".repeat(200_000),
            "digits and separators" to "1-".repeat(200_000),
            "bearer word" to "bearer ".repeat(50_000),
            "equals signs" to "token=".repeat(50_000),
            "begin markers" to "-----BEGIN ".repeat(20_000),
            "slashes" to "/home/".repeat(50_000),
            "url scheme" to "://".repeat(80_000),
            "jwt prefix" to "eyJ".repeat(80_000),
            "quotes" to "password=\"".repeat(50_000),
            "home repeat" to "/home/".repeat(300_000),
            "users repeat" to "/Users/".repeat(300_000),
            "unterminated private keys" to ("-----BEGIN " + "PRIVATE KEY-----\n").repeat(100_000)
        )
        for ((name, input) in cases) {
            val s = System.nanoTime()
            val r = scrub(input)
            val ms = (System.nanoTime() - s) / 1_000_000
            timings["hostile " + name] = ms
            check("hostile input stays fast: " + name, ms < 5000, "ms=" + ms + " out=" + r.text.length)
        }
        // scaling check: 4x input should take well under 16x time
        val small = "a.".repeat(100_000) + "@" + "b.".repeat(1000)
        val big = "a.".repeat(400_000) + "@" + "b.".repeat(4000)
        scrub(small)
        var s = System.nanoTime(); scrub(small); val tSmall = (System.nanoTime() - s) / 1_000_000.0
        s = System.nanoTime(); scrub(big); val tBig = (System.nanoTime() - s) / 1_000_000.0
        timings["scale small"] = tSmall.toLong(); timings["scale big"] = tBig.toLong()
        check("scrub time scales near linearly", tBig < (tSmall + 5) * 8, "small=" + tSmall + " big=" + tBig)
    }

    // Line lookup scaling
    run {
        val sb = StringBuilder()
        repeat(200_000) { sb.append("line ").append(it).append('\n') }
        val text = sb.toString()
        val li = LineIndex(text)
        val s = System.nanoTime()
        var acc = 0L
        for (k in 0 until 200_000) acc += li.lineOf((k * 7) % text.length).toLong()
        val ms = (System.nanoTime() - s) / 1_000_000
        timings["line lookups 200k"] = ms
        check("200k line lookups over 200k lines stay fast", ms < 3000 && acc > 0, "ms=" + ms)
    }

    // Safe text and paths
    run {
        val esc = SafeText.escapeControls("ok\u001b[31mRED\u001b[0m\u0007")
        check("escapes ANSI and control characters", !esc.contains("\u001b") && !esc.contains("\u0007") && esc.contains("\\u001b"), esc)
        check("traversal detects parent segments", SafeText.hasTraversalSegment("../x") && SafeText.hasTraversalSegment("a/../../b") && SafeText.hasTraversalSegment("a\\..\\b"))
        check("dot dot hidden name is not traversal", !SafeText.hasTraversalSegment("..hidden") && !SafeText.hasTraversalSegment("dir/..hidden/file") && !SafeText.hasTraversalSegment("..."))
    }

    // Options
    run {
        val d = RecordOptions.fromJson(Json.Str("not an object"))
        check("non object options fall back to defaults", d == RecordOptions())
        val d2 = RecordOptions.fromJson(null)
        check("missing options fall back to defaults", d2 == RecordOptions())
        val d3 = RecordOptions.fromJson(Json.parse("""{"maxDepth":2,"maxFiles":"x"}"""))
        check("partial options override only valid fields", d3.maxDepth == 2 && d3.maxFiles == RecordOptions().maxFiles)
    }

    // Real input fixture
    val demo = fixtures.resolve("session_demo")
    run {
        if (!Files.isDirectory(demo)) { check("fixture session_demo exists", false, demo.toString()); return@run }
        val out = tmp.resolve("demo_bundle")
        val r = FlightRecorder().record(demo.toString(), out.toString())
        timings["record demo"] = r.elapsedMs
        check("records demo session", r.steps > 0 && r.frames > 0 && r.checks > 0, "steps=" + r.steps + " frames=" + r.frames + " checks=" + r.checks)
        check("demo record reports complete", r.complete)
        check("demo record redacts secrets", r.redactions > 0, "redactions=" + r.redactions)
        val v = FlightRecorder().verify(out.toString())
        timings["verify demo"] = v.elapsedMs
        check("verify passes on fresh bundle", v.ok && v.exitCode == 0, v.problems.toString() + v.residual.toString())
        check("verify reports zero residual secret patterns", v.residual.isEmpty())

        // bundle contents contain no fixture secrets
        val all = StringBuilder()
        Files.walk(out).use { st -> st.filter { Files.isRegularFile(it) }.forEach { all.append(String(Files.readAllBytes(it), StandardCharsets.ISO_8859_1)).append('\n') } }
        val text = all.toString()
        val forbidden = listOf(fakeGithub, fakeAws, fakeStripe, fakeTwilioSk, fakeOpenAi, fakeZoho, "fixturebuilder", "fixturemac", "415-555-0142", "@example.org", "hunter2secretvalue")
        val found = forbidden.filter { text.contains(it) }
        check("bundle contains none of the fixture secrets", found.isEmpty(), "found=" + found.size)
        check("fixture synthetic home paths are fully scrubbed in bundle", !text.contains("fixturebuilder") && !text.contains("fixturemac") && !text.contains("/home/") && !text.contains("/Users/"))
        check("bundle format name is not mistaken for a token", text.contains(BUNDLE_FORMAT))
        check("bundle text has no raw email addresses", Scrubber().residualFindings(text).none { it.category == "email" })

        val scene = Json.parse(String(Files.readAllBytes(out.resolve("scene.json")), StandardCharsets.UTF_8))
        val ids = (scene.get("windows") as Json.Arr).items.map { it.get("id")?.asStr() }
        check("scene has the three windows", ids == listOf("timeline", "frames", "checks"), ids.toString())
        check("jvm adapter validates scene without claiming SDK", JvmSpatialSceneAdapter().bind(scene).contains("not linked"))
        val session = Json.parse(String(Files.readAllBytes(out.resolve("session.json")), StandardCharsets.UTF_8))
        val frames = (session.get("frames") as Json.Arr).items
        check("frames carry diff metadata", frames.size < 2 || frames[1].get("diffFromPrevious") is Json.Obj)
        val audit = Json.parse(String(Files.readAllBytes(out.resolve("scrub_audit.json")), StandardCharsets.UTF_8))
        check("scrub audit badge is PASS", audit.get("badge")?.asStr() == "PASS")

        // determinism
        val out2 = tmp.resolve("demo_bundle_2")
        val r2 = FlightRecorder().record(demo.toString(), out2.toString())
        check("bundle hash is deterministic across runs", r.bundleSha256 == r2.bundleSha256)

        // tamper
        val sp = out.resolve("session.json")
        val orig = Files.readAllBytes(sp)
        Files.write(sp, String(orig, StandardCharsets.UTF_8).replaceFirst("Timeline", "timeline").let { s -> if (s == String(orig, StandardCharsets.UTF_8)) String(orig, StandardCharsets.UTF_8) + " " else s }.toByteArray())
        val vt = FlightRecorder().verify(out.toString())
        check("verify detects tampered session", !vt.ok && vt.exitCode == 1, vt.problems.toString())
        Files.write(sp, orig)

        // injected secret after recording, with manifest recomputed, still fails residual scan
        val injected = String(orig, StandardCharsets.UTF_8).replaceFirst("\"title\":\"", "\"title\":\"" + fakeGithub + " ")
        Files.write(sp, injected.toByteArray())
        rewriteManifest(out)
        val vi = FlightRecorder().verify(out.toString())
        check("verify fails when a secret is injected and hashes are recomputed", !vi.ok && vi.residual.isNotEmpty(), "residual=" + vi.residual.size)
        Files.write(sp, orig)
        rewriteManifest(out)
        check("verify passes again after restore", FlightRecorder().verify(out.toString()).ok)

        // extra unlisted file
        Files.write(out.resolve("extra.txt"), "hello".toByteArray())
        check("verify detects unlisted file", !FlightRecorder().verify(out.toString()).ok)
        Files.delete(out.resolve("extra.txt"))
    }

    // dot dot hidden names are read
    run {
        val d = tmp.resolve("hidden_case")
        Files.createDirectories(d)
        Files.write(d.resolve("..hidden.log"), "2026-12-26T03:00:00Z [ok] hidden step\n".toByteArray())
        Files.write(d.resolve("normal.log"), "2026-12-26T03:00:01Z [ok] normal step\n".toByteArray())
        val out = tmp.resolve("hidden_bundle")
        val r = FlightRecorder().record(d.toString(), out.toString())
        check("files named ..hidden are not skipped", r.steps == 2, "steps=" + r.steps)
    }

    // traversal input rejected
    run {
        val code = Cli.run(listOf("record", "../somewhere", "--out", tmp.resolve("x").toString()), System.out, System.err)
        check("record rejects parent traversal input with exit 2", code == 2, "code=" + code)
        val code2 = Cli.run(listOf("verify", "a/../../b"), System.out, System.err)
        check("verify rejects parent traversal with exit 2", code2 == 2, "code=" + code2)
    }

    // unreadable root
    run {
        val f = tmp.resolve("noperm.log")
        Files.write(f, "secret\n".toByteArray())
        Files.setPosixFilePermissions(f, emptySet())
        val code = Cli.run(listOf("record", f.toString(), "--out", tmp.resolve("noperm_bundle").toString()), System.out, System.err)
        check("chmod 000 file root exits 2", code == 2, "code=" + code)
        Files.setPosixFilePermissions(f, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
        val d = tmp.resolve("noperm_dir")
        Files.createDirectories(d)
        Files.write(d.resolve("a.log"), "a\n".toByteArray())
        Files.setPosixFilePermissions(d, emptySet())
        val code2 = Cli.run(listOf("record", d.toString(), "--out", tmp.resolve("noperm_dir_bundle").toString()), System.out, System.err)
        check("chmod 000 directory root exits 2", code2 == 2, "code=" + code2)
        Files.setPosixFilePermissions(d, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE))
    }

    // unreadable child, depth cap, file cap set complete false
    run {
        val d = tmp.resolve("partial")
        Files.createDirectories(d.resolve("locked"))
        Files.write(d.resolve("a.log"), "step a\n".toByteArray())
        Files.write(d.resolve("locked").resolve("b.log"), "step b\n".toByteArray())
        Files.setPosixFilePermissions(d.resolve("locked"), emptySet())
        val out = tmp.resolve("partial_bundle")
        val r = FlightRecorder().record(d.toString(), out.toString())
        check("unreadable child directory sets complete false", !r.complete)
        Files.setPosixFilePermissions(d.resolve("locked"), setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE))

        val d2 = tmp.resolve("deep")
        Files.createDirectories(d2.resolve("l1/l2/l3"))
        Files.write(d2.resolve("top.log"), "top\n".toByteArray())
        Files.write(d2.resolve("l1/l2/l3/deep.log"), "deep\n".toByteArray())
        val r2 = FlightRecorder().record(d2.toString(), tmp.resolve("deep_bundle").toString(), RecordOptions(maxDepth = 1))
        check("depth cap sets complete false", !r2.complete)

        val d3 = tmp.resolve("many")
        Files.createDirectories(d3)
        for (k in 1..5) Files.write(d3.resolve("f" + k + ".log"), ("line " + k + "\n").toByteArray())
        val r3 = FlightRecorder().record(d3.toString(), tmp.resolve("many_bundle").toString(), RecordOptions(maxFiles = 3))
        check("file cap sets complete false", !r3.complete)
    }

    // CLI human output escapes hostile file names
    run {
        val code = Cli.run(listOf("record", tmp.resolve("missing\u001b[31mname").toString()), System.out, System.err)
        check("missing input exits 2", code == 2, "code=" + code)
        val code2 = Cli.run(listOf("frobnicate"), System.out, System.err)
        check("unknown command exits 2", code2 == 2)
    }


    // ===== Layer 2 regression tests (PAFR-01 to PAFR-11) =====
    fun cli(args: List<String>): Int = Cli.run(args, System.out, System.err)
    fun freshDir(name: String): Path { val d = tmp.resolve(name); Files.createDirectories(d); return d }
    fun readText(p: Path): String = String(Files.readAllBytes(p), StandardCharsets.UTF_8)

    // PAFR-01: record exits 3 when the scan is incomplete, 0 when complete
    run {
        val d = freshDir("l2_incomplete")
        Files.write(d.resolve("a.log"), "step a\n".toByteArray())
        Files.createDirectories(d.resolve("deep").resolve("deeper"))
        Files.write(d.resolve("deep").resolve("deeper").resolve("b.log"), "step b\n".toByteArray())
        val code = cli(listOf("record", d.toString(), "--out", tmp.resolve("l2_incomplete_bundle").toString(), "--options", "{\"maxDepth\":1}"))
        check("PAFR-01 incomplete record exits 3", code == 3, "code=" + code)
        val ok = freshDir("l2_complete")
        Files.write(ok.resolve("a.log"), "step a\n".toByteArray())
        val code2 = cli(listOf("record", ok.toString(), "--out", tmp.resolve("l2_complete_bundle").toString()))
        check("PAFR-01 complete record exits 0", code2 == 0, "code=" + code2)
    }

    // PAFR-02: verify fails on an incomplete bundle and when the 10,000 entry limit is hit
    run {
        val d = freshDir("l2_verify_incomplete")
        Files.write(d.resolve("a.log"), "step a\n".toByteArray())
        Files.createDirectories(d.resolve("deep").resolve("deeper"))
        Files.write(d.resolve("deep").resolve("deeper").resolve("b.log"), "step b\n".toByteArray())
        val b = tmp.resolve("l2_verify_incomplete_bundle")
        FlightRecorder().record(d.toString(), b.toString(), RecordOptions(maxDepth = 1))
        val v = FlightRecorder().verify(b.toString())
        check("PAFR-02 verify fails on incomplete bundle", !v.ok && v.exitCode == 1 && !v.complete, v.problems.toString())
        val code = cli(listOf("verify", b.toString()))
        check("PAFR-02 verify CLI exits 1 on incomplete bundle", code == 1, "code=" + code)

        val big = tmp.resolve("l2_complete_bundle")
        val extra = big.resolve("extra_entries")
        Files.createDirectories(extra)
        for (k in 0 until 10_001) Files.write(extra.resolve("e" + k), ByteArray(0))
        val vb = FlightRecorder().verify(big.toString())
        check("PAFR-02 verify fails past 10000 entries", !vb.ok && vb.problems.any { it.contains("more than 10000 entries") }, "ok=" + vb.ok + " problems=" + vb.problems.take(3))
    }

    // PAFR-03: manifest complete is sealed by the bundle hash and cross-checked with session.json
    run {
        val d = freshDir("l2_seal")
        Files.write(d.resolve("a.log"), "step a\n".toByteArray())
        Files.createDirectories(d.resolve("deep").resolve("deeper"))
        Files.write(d.resolve("deep").resolve("deeper").resolve("b.log"), "step b\n".toByteArray())
        val b = tmp.resolve("l2_seal_bundle")
        FlightRecorder().record(d.toString(), b.toString(), RecordOptions(maxDepth = 1))
        val mp = b.resolve("manifest.json")
        val origManifest = readText(mp)
        check("PAFR-03 incomplete bundle manifest says complete false", origManifest.contains("\"complete\": false"))
        Files.write(mp, origManifest.replace("\"complete\": false", "\"complete\": true").toByteArray())
        val v1 = FlightRecorder().verify(b.toString())
        check("PAFR-03 flipping manifest complete alone fails verify", !v1.ok && v1.problems.any { it.contains("bundle hash mismatch") }, v1.problems.toString())
        // attacker also recomputes the bundle hash with the forged complete value
        val entries = ArrayList<Pair<String, String>>()
        Files.walk(b).use { st -> st.filter { Files.isRegularFile(it) }.forEach { p -> val r = b.relativize(p).toString(); if (r != "manifest.json") entries.add(r to SafeText.sha256Hex(Files.readAllBytes(p))) } }
        val forged = FlightRecorder.computeBundleHash(entries, true)
        val flipped = origManifest.replace("\"complete\": false", "\"complete\": true")
        val oldHash = Regex("\"bundleSha256\": \"([0-9a-f]{64})\"").find(flipped)!!.groupValues[1]
        Files.write(mp, flipped.replace(oldHash, forged).toByteArray())
        val v2 = FlightRecorder().verify(b.toString())
        check("PAFR-03 forged complete with recomputed hash fails session cross-check", !v2.ok && v2.problems.any { it.contains("does not match session.json") }, v2.problems.toString())
        Files.write(mp, origManifest.toByteArray())
        val honest = FlightRecorder.computeBundleHash(entries, false)
        check("PAFR-03 complete flag changes the bundle hash", honest != forged)
    }

    // PAFR-04: record refuses symlinked output targets
    run {
        val d = freshDir("l2_symlink_src")
        Files.write(d.resolve("a.log"), "step a\n".toByteArray())
        val outside = freshDir("l2_outside")
        Files.write(outside.resolve("victim.txt"), "keep me".toByteArray())

        val linkOut = tmp.resolve("l2_link_out")
        Files.createSymbolicLink(linkOut, outside)
        val c0 = cli(listOf("record", d.toString(), "--out", linkOut.toString()))
        check("PAFR-04 symlinked output folder refused", c0 == 2, "code=" + c0)

        val b1 = freshDir("l2_frames_link_bundle")
        Files.createSymbolicLink(b1.resolve("frames"), outside)
        val c1 = cli(listOf("record", d.toString(), "--out", b1.toString()))
        check("PAFR-04 symlinked frames dir refused", c1 == 2 && !Files.exists(outside.resolve("frame-001.png")) && readText(outside.resolve("victim.txt")) == "keep me", "code=" + c1)

        val b2 = freshDir("l2_session_link_bundle")
        Files.createDirectories(b2.resolve("frames"))
        Files.createSymbolicLink(b2.resolve("session.json"), outside.resolve("victim.txt"))
        val c2 = cli(listOf("record", d.toString(), "--out", b2.toString()))
        check("PAFR-04 symlinked session.json refused", c2 == 2 && readText(outside.resolve("victim.txt")) == "keep me", "code=" + c2)

        val b3 = freshDir("l2_manifest_link_bundle")
        Files.createSymbolicLink(b3.resolve("manifest.json"), outside.resolve("victim.txt"))
        val c3 = cli(listOf("record", d.toString(), "--out", b3.toString()))
        check("PAFR-04 symlinked manifest.json refused", c3 == 2 && readText(outside.resolve("victim.txt")) == "keep me", "code=" + c3)

        val b4 = freshDir("l2_normal_bundle")
        val c4 = cli(listOf("record", d.toString(), "--out", b4.toString()))
        val c5 = cli(listOf("record", d.toString(), "--out", b4.toString()))
        check("PAFR-04 normal output and re-record still succeed", c4 == 0 && c5 == 0, "codes=" + c4 + "," + c5)
    }

    // PAFR-05: [REDACTED prefix does not skip redaction, exact known marker does
    run {
        val cred = "genericcredential" + "value123"
        for ((label, line) in listOf(
            "authorization" to ("Authorization: [REDACTED]" + cred),
            "cookie" to ("Cookie: [REDACTED]sid=" + cred),
            "api key" to ("X-Api-Key: [REDACTED" + cred),
            "url" to ("https://user:[REDACTED]" + cred + "@example.com/x")
        )) {
            val r = scrub(line)
            val residual = Scrubber().residualFindings(line)
            check("PAFR-05 " + label + " value starting with [REDACTED is redacted", !r.text.contains(cred) && residual.isNotEmpty(), r.text)
        }
        val unknown = "Authorization: [REDACTED:not_a_category]" + cred
        check("PAFR-05 unknown redaction category is not trusted", !scrub(unknown).text.contains(cred), scrub(unknown).text)
        val exact = "Authorization: [REDACTED:auth_header]"
        val re = scrub(exact)
        check("PAFR-05 exact known marker stays unchanged", re.text == exact && re.total == 0 && Scrubber().residualFindings(exact).isEmpty(), re.text)
        val twice = scrub("Authorization: Bearer " + cred)
        check("PAFR-05 scrubbing is idempotent", scrub(twice.text).text == twice.text && Scrubber().residualFindings(twice.text).isEmpty(), twice.text)
    }

    // PAFR-06: symlink and FIFO children mark the scan incomplete
    run {
        val d = freshDir("l2_skip_children")
        Files.write(d.resolve("a.log"), "step a\n".toByteArray())
        Files.createSymbolicLink(d.resolve("link.log"), d.resolve("a.log"))
        val r = FlightRecorder().record(d.toString(), tmp.resolve("l2_skip_link_bundle").toString())
        check("PAFR-06 symlink child sets complete false", !r.complete)
        val f = freshDir("l2_fifo_children")
        Files.write(f.resolve("a.log"), "step a\n".toByteArray())
        val mk = ProcessBuilder("mkfifo", f.resolve("pipe.log").toString()).start().waitFor()
        if (mk == 0) {
            val code = cli(listOf("record", f.toString(), "--out", tmp.resolve("l2_skip_fifo_bundle").toString()))
            val rf = FlightRecorder().record(f.toString(), tmp.resolve("l2_skip_fifo_bundle2").toString())
            check("PAFR-06 FIFO child sets complete false and record exits 3", !rf.complete && code == 3, "code=" + code + " complete=" + rf.complete)
        } else {
            check("PAFR-06 FIFO child sets complete false and record exits 3", false, "mkfifo failed")
        }
    }

    // PAFR-07: scene enforces verify path, symlink, size and integrity checks
    run {
        val good = tmp.resolve("l2_scene_good_bundle")
        FlightRecorder().record(freshDir("l2_complete").toString(), good.toString())
        val c0 = cli(listOf("scene", good.toString()))
        check("PAFR-07 scene works on a verified bundle", c0 == 0, "code=" + c0)
        val c1 = cli(listOf("scene", good.toString() + "/../l2_complete_bundle"))
        check("PAFR-07 scene rejects parent traversal", c1 == 2, "code=" + c1)
        val link = tmp.resolve("l2_scene_link")
        Files.createSymbolicLink(link, good)
        val c2 = cli(listOf("scene", link.toString()))
        check("PAFR-07 scene rejects symlink bundle", c2 == 2, "code=" + c2)
        val outside = tmp.resolve("l2_outside_scene.json")
        Files.write(outside, "{\"windows\":[]}".toByteArray())
        val b = tmp.resolve("l2_scene_file_link_bundle")
        FlightRecorder().record(freshDir("l2_complete").toString(), b.toString())
        Files.delete(b.resolve("scene.json"))
        Files.createSymbolicLink(b.resolve("scene.json"), outside)
        val c3 = cli(listOf("scene", b.toString()))
        check("PAFR-07 scene rejects symlink scene.json", c3 != 0, "code=" + c3)
        val t = tmp.resolve("l2_scene_tamper_bundle")
        FlightRecorder().record(freshDir("l2_complete").toString(), t.toString())
        Files.write(t.resolve("session.json"), (readText(t.resolve("session.json")) + " ").toByteArray())
        val c4 = cli(listOf("scene", t.toString()))
        check("PAFR-07 scene refuses bundle that fails verify", c4 == 1, "code=" + c4)
        val bigScene = tmp.resolve("l2_scene_big_bundle")
        FlightRecorder().record(freshDir("l2_complete").toString(), bigScene.toString())
        java.io.RandomAccessFile(bigScene.resolve("scene.json").toFile(), "rw").use { it.setLength(Cli.MAX_SCENE_BYTES + 1) }
        val c5 = cli(listOf("scene", bigScene.toString()))
        check("PAFR-07 scene rejects oversized scene.json", c5 == 2, "code=" + c5)
    }

    // PAFR-08: percent-encoded and zero-width split secrets are scrubbed
    run {
        val pct = fakeGithub.replace("_", "%5F")
        val r1 = scrub("token " + pct + " end")
        check("PAFR-08 percent encoded github token is scrubbed", !r1.text.contains("%5F") && !r1.text.contains(fakeGithub) && r1.text.contains("[REDACTED:github_token]"), r1.text)
        check("PAFR-08 residual scan flags percent encoded token", Scrubber().residualFindings("token " + pct).any { it.category == "github_token" })
        val zw = fakeGithub.substring(0, 3) + "\u200B" + fakeGithub.substring(3, 10) + "\uFEFF" + fakeGithub.substring(10)
        val r2 = scrub("token " + zw + " end")
        check("PAFR-08 zero width split github token is scrubbed", !r2.text.contains(fakeGithub.substring(10)) && r2.text.contains("[REDACTED:github_token]"), r2.text)
        val pctAws = fakeAws.substring(0, 4) + "%41" + fakeAws.substring(5)
        val r3 = scrub("aws " + pctAws)
        check("PAFR-08 percent encoded aws key is scrubbed", !r3.text.contains(fakeAws.substring(5)), r3.text)
        val plain = "nothing secret here, 50% done, 100%25 fine"
        check("PAFR-08 ordinary percent text is kept", scrub(plain).text == plain, scrub(plain).text)
        val hdr = "Authorization: Bearer " + "abc%44efgh" + "ijkl"
        check("PAFR-08 percent encoded header credential is scrubbed", !scrub(hdr).text.contains("efgh"), scrub(hdr).text)
    }

    // PAFR-09: bidi overrides and isolates are escaped
    run {
        val bidi = "a\u202Eb\u202Ac\u2066d\u2069e"
        val h = SafeText.escapeControls(bidi)
        check("PAFR-09 human output escapes bidi characters", !h.contains("\u202E") && h.contains("\\u202e") && h.contains("\\u202a") && h.contains("\\u2066") && h.contains("\\u2069"), h)
        val j = Json.canonical(Json.Str(bidi))
        check("PAFR-09 JSON writer escapes bidi characters", !j.contains("\u202E") && j.contains("\\u202e") && j.contains("\\u2069"), j)
    }

    // PAFR-10: build script uses NUL delimited file lists
    run {
        val bs = readText(Paths.get("tools/build.sh"))
        check("PAFR-10 build.sh uses mapfile and find -print0", bs.contains("mapfile -d ''") && bs.contains("-print0") && !bs.contains("$(find"), "")
        val dir = freshDir("l2 build copy")
        // whitespace-safe listing: a source name with a space stays one argument
        val probe = ProcessBuilder("bash", "-c", "mapfile -d '' f < <(printf 'a b.kt\\0c.kt\\0'); echo \${#f[@]}; printf '%s|' \"\${f[@]}\"").start()
        val outp = String(probe.inputStream.readAllBytes()).trim()
        check("PAFR-10 NUL delimited mapfile keeps spaced names whole", outp.startsWith("2") && outp.contains("a b.kt|"), outp)
    }

    // PAFR-11: invalid --options exits 2
    run {
        val d = freshDir("l2_complete")
        val c1 = cli(listOf("record", d.toString(), "--out", tmp.resolve("l2_opts1").toString(), "--options", "{bad json"))
        check("PAFR-11 invalid options JSON exits 2", c1 == 2, "code=" + c1)
        val c2 = cli(listOf("record", d.toString(), "--out", tmp.resolve("l2_opts2").toString(), "--options", "[1,2]"))
        check("PAFR-11 non object options exits 2", c2 == 2, "code=" + c2)
        val c3 = cli(listOf("record", d.toString(), "--out", tmp.resolve("l2_opts3").toString(), "--options", "{\"maxDepth\":2}"))
        check("PAFR-11 valid options object exits 0", c3 == 0, "code=" + c3)
        check("PAFR-11 invalid options writes no bundle", !Files.exists(tmp.resolve("l2_opts1")))
    }

    val total = (System.nanoTime() - t0) / 1_000_000
    println("TIMINGS " + timings.entries.joinToString(" ") { it.key.replace(' ', '_') + "=" + it.value + "ms" })
    println("SUMMARY passed=" + passed + " failed=" + failed + " elapsed_ms=" + total)
    for (f in failures) println("FAILED " + f)
    kotlin.system.exitProcess(if (failed == 0) 0 else 1)
}

private fun rewriteManifest(dir: Path) {
    val entries = ArrayList<Pair<String, String>>()
    Files.walk(dir).use { st ->
        st.filter { Files.isRegularFile(it) }.forEach { p ->
            val r = dir.relativize(p).toString().replace('\\', '/')
            if (r != "manifest.json") entries.add(r to SafeText.sha256Hex(Files.readAllBytes(p)))
        }
    }
    entries.sortBy { it.first }
    val manifestPath = dir.resolve("manifest.json")
    val old = Json.parse(String(Files.readAllBytes(manifestPath), StandardCharsets.UTF_8))
    val manifest = Json.obj(
        "format" to Json.of(BUNDLE_FORMAT),
        "bundleSha256" to Json.of(FlightRecorder.computeBundleHash(entries, (old.get("complete") as? Json.Bool)?.value ?: false)),
        "complete" to (old.get("complete") ?: Json.of(true)),
        "files" to Json.arr(entries.map { Json.obj("path" to Json.of(it.first), "sha256" to Json.of(it.second)) })
    )
    Files.write(manifestPath, Json.pretty(manifest).toByteArray())
}
