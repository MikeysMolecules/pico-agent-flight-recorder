package com.isu.flightrecorder

/**
 * Spatial scene model for the three window replay.
 *
 * This is a pure Kotlin description of window placement and panel content. It does not call the
 * PICO Spatial SDK. A Spatial SDK host binds this model through [PicoSpatialSceneAdapter].
 */
object SpatialScene {
    const val LAYOUT = "shared-space-three-window-arc"

    fun build(session: Json): Json {
        val steps = (session.get("steps") as? Json.Arr)?.items ?: emptyList()
        val frames = (session.get("frames") as? Json.Arr)?.items ?: emptyList()
        val checks = (session.get("checks") as? Json.Arr)?.items ?: emptyList()
        val complete = (session.get("complete") as? Json.Bool)?.value ?: false

        val timelineRows = steps.map { s ->
            Json.obj(
                "index" to (s.get("index") ?: Json.Null),
                "ts" to (s.get("ts") ?: Json.Null),
                "elapsedMs" to (s.get("elapsedMs") ?: Json.Null),
                "kind" to (s.get("kind") ?: Json.Null),
                "action" to (s.get("action") ?: Json.Null),
                "status" to (s.get("status") ?: Json.Null),
                "badge" to Json.of(badge(s.get("status")?.asStr())),
                "frame" to (s.get("frame") ?: Json.Null)
            )
        }
        val frameRows = frames.map { f ->
            Json.obj(
                "id" to (f.get("id") ?: Json.Null),
                "file" to (f.get("file") ?: Json.Null),
                "label" to (f.get("label") ?: Json.Null),
                "linkedSteps" to (f.get("linkedSteps") ?: Json.arr(emptyList())),
                "diffFromPrevious" to (f.get("diffFromPrevious") ?: Json.Null),
                "width" to (f.get("width") ?: Json.Null),
                "height" to (f.get("height") ?: Json.Null)
            )
        }
        val checkRows = checks.map { c ->
            Json.obj(
                "name" to (c.get("name") ?: Json.Null),
                "status" to (c.get("status") ?: Json.Null),
                "badge" to Json.of(badge(c.get("status")?.asStr())),
                "detail" to (c.get("detail") ?: Json.Null)
            )
        }.toMutableList()

        val windows = listOf(
            window("timeline", "Timeline Panel", -1.1, 1.4, -2.2, 22.0, timelineRows.size,
                Json.obj("rows" to Json.arr(timelineRows), "scrubber" to Json.of("step"))),
            window("frames", "Emulator Screenshots Panel", 0.0, 1.45, -2.4, 0.0, frameRows.size,
                Json.obj("frames" to Json.arr(frameRows), "scrubber" to Json.of("frame"), "syncedTo" to Json.of("timeline"))),
            window("checks", "Checks and Verification Panel", 1.1, 1.4, -2.2, -22.0, checkRows.size,
                Json.obj("checks" to Json.arr(checkRows), "secretScrubberBadge" to Json.of("see scrub_audit.json")))
        )
        return Json.obj(
            "layout" to Json.of(LAYOUT),
            "units" to Json.of("meters, yaw in degrees, viewer at origin facing negative z"),
            "title" to (session.get("title") ?: Json.Null),
            "complete" to Json.of(complete),
            "interactions" to Json.arr(listOf(
                Json.of("pinch on the timeline steps forward or back and moves the synced screenshot"),
                Json.of("pinch and pull a screenshot out of its panel to inspect it closer"),
                Json.of("the checks panel shows the secret scrubber audit badge")
            )),
            "windows" to Json.arr(windows)
        )
    }

    private fun badge(status: String?): String = when (status) {
        "ok" -> "PASS"
        "fail" -> "FAIL"
        "warn" -> "WARN"
        "running" -> "RUNNING"
        "skipped" -> "SKIPPED"
        else -> "INFO"
    }

    private fun window(id: String, title: String, x: Double, y: Double, z: Double, yaw: Double, count: Int, content: Json): Json =
        Json.obj(
            "id" to Json.of(id),
            "title" to Json.of(title),
            "position" to Json.obj("x" to Json.Num(fmt(x)), "y" to Json.Num(fmt(y)), "z" to Json.Num(fmt(z))),
            "yawDegrees" to Json.Num(fmt(yaw)),
            "sizeMeters" to Json.obj("width" to Json.Num("1.0"), "height" to Json.Num("0.7")),
            "itemCount" to Json.of(count),
            "content" to content
        )

    private fun fmt(d: Double): String = if (d == d.toLong().toDouble()) d.toLong().toString() + ".0" else d.toString()
}

/**
 * Boundary for a PICO Spatial SDK host.
 *
 * The SDK classes are not on this JVM build classpath, so no SDK call is made here. The Android
 * host described in the iMac emulator verification plan implements this interface with real
 * Spatial SDK window containers.
 */
interface PicoSpatialSceneAdapter {
    val sdkLinked: Boolean
    fun bind(scene: Json): String
}

/** JVM adapter used by the command line tool. It validates the scene and reports that no SDK is linked. */
class JvmSpatialSceneAdapter : PicoSpatialSceneAdapter {
    override val sdkLinked: Boolean = false

    override fun bind(scene: Json): String {
        val windows = (scene.get("windows") as? Json.Arr)?.items ?: throw IllegalArgumentException("scene has no windows")
        val ids = windows.mapNotNull { it.get("id")?.asStr() }
        val required = listOf("timeline", "frames", "checks")
        for (r in required) if (!ids.contains(r)) throw IllegalArgumentException("scene is missing window " + r)
        return "scene model valid with " + windows.size + " windows; PICO Spatial SDK not linked in this JVM build"
    }
}
