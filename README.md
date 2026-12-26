# Agent Flight Recorder

Agent Flight Recorder turns the saved log of an AI coding agent build session into a replay bundle for a three window spatial app, so a person can step through what the agent did, see the emulator screenshots for each step, and check which checks passed. Before anything is written, it scrubs secret shaped text such as tokens, headers, emails, phone numbers and home folder names, and it seals the bundle with a SHA 256 hash that the verify command checks.

## Give This to Your AI Coding Bot

```
Build and test Agent Flight Recorder from this folder with tools/test.sh, using a JDK 17 or newer and kotlinc on the PATH or set as KOTLINC and JAVA. Then run bin/flight-recorder record fixtures/session_demo --out /tmp/demo.flightbundle and bin/flight-recorder verify /tmp/demo.flightbundle. Do not change files unless I ask. Tell me the test summary line, the verify result, and the elapsed milliseconds.
```

## What is inside

* A pure Kotlin core that runs on the JVM with no third party libraries.
* A session ingestion engine that reads a session JSON file, JSON lines, plain log lines, a checks file, and PNG or JPEG screenshots from one file or a folder.
* A strict secret scrubber written as linear scans with no regular expressions. It covers private key blocks, secret values copied from the current environment, Authorization, Bearer, Cookie and API key headers, cloud, forge, payment, messaging and platform token shapes, signed web tokens, passwords inside URLs, secret assignments, emails, phone numbers, and the user name in home folder paths.
* A canonical bundle with session data, a spatial scene model, copied frames, a scrub audit, and a manifest. The bundle hash covers every file.
* A spatial scene model that places three windows on an arc in shared space: the Timeline Panel, the Emulator Screenshots Panel, and the Checks and Verification Panel.
* A PICO Spatial SDK adapter interface. This JVM build does not link the Spatial SDK and does not claim to. The Android host attaches the real SDK through that interface.

## The three windows

1. Timeline Panel: each agent step in order, with timestamp, elapsed milliseconds, kind, action and a status badge.
2. Emulator Screenshots Panel: frames synced to the timeline steps, with a frame scrubber position and byte level frame difference metadata against the previous frame.
3. Checks and Verification Panel: compile, unit, adversarial and security scan results from the checks file, plus the secret scrubber audit badge.

## Build and run

```
tools/build.sh
bin/flight-recorder record fixtures/session_demo --out /tmp/demo.flightbundle
bin/flight-recorder verify /tmp/demo.flightbundle
bin/flight-recorder scene /tmp/demo.flightbundle --json
tools/test.sh
```

Options for record can be passed as a JSON object with the options flag shown below. When the options flag is given, a value that is not valid JSON or not a JSON object stops the run with exit code 2. Inside a valid object, values that are missing or out of range fall back to the defaults.

```
bin/flight-recorder record fixtures/session_demo --options '{"maxDepth":4,"maxFiles":200}'
```

## Exit codes

* 0 means success, or verify passed.
* 1 means verify failed because a file changed, is missing, is unlisted, or still matches a secret pattern.
* 2 means a usage error, or an input or bundle path that is missing, unreadable, a symbolic link, or contains a parent folder traversal segment. It also means the options value is not a valid JSON object.
* 3 means record finished but the scan was incomplete, because some entries were skipped, unreadable, or past a cap. The bundle is still written and marked complete false.

## Safety behavior

* An input path whose owner read permission is removed is reported as unreadable with exit code 2, even when run as the root user.
* A child folder that cannot be read, a depth cap, a file cap, or a skipped symbolic link or special file (such as a FIFO) marks the bundle `complete: false` and lists what was skipped. record then exits with code 3.
* verify passes only when the bundle is complete, the manifest complete value matches the hashed session file, and every entry was checked. The complete value is part of the bundle hash.
* record refuses to write through a symbolic link at the output folder, its frames folder, or any bundle file it writes.
* scene applies the same path, symbolic link, and integrity checks as verify, caps the size of the scene file, and refuses a bundle that fails verification.
* Symbolic links are not followed.
* A file named with two leading dots, such as a hidden name, is read normally. Only a path segment that is exactly two dots is treated as traversal.
* Human readable output escapes terminal control characters.
* A screenshot whose bytes contain secret shaped text is replaced with a small placeholder image and counted in the audit.
* Line numbers are found with one pass that records newline offsets and a binary search per lookup.

## Limits

* The fixture session is synthetic and labeled as a fixture. It is not a captured PICO emulator session.
* Frame difference metadata compares stored bytes. It is not a pixel decode.
* The Android and PICO Spatial SDK layer is not built here, because the SDK and the official emulator need the PICO toolchain on a Mac or Windows host.

## License

MIT. See LICENSE.
