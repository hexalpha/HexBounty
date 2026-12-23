# HexBounty Burp operator bridge

Build against Kali's distribution-managed Burp Montoya API with Java 21 bytecode:

```sh
HEXB_BURP_BRIDGE_CONFIG="$HOME/.local/share/hexbounty/phase100-apps/burp-contract.properties" \
  /path/to/HexBounty/integrations/hexbounty-burp-bridge/build.sh
```

The output is `$HOME/.local/share/hexbounty/phase100-build/hexbounty-burp-bridge.jar`.
`javac --release 21` is enforced even with JDK 25. A clean temporary compilation prevents stale/API classes from entering the JAR. All `HexBountyBridge*.class` files, including generated inner classes, are packaged and every class major version is checked (maximum 65). The API and contract fixture are excluded from the extension artifact. `JAVA` can select a test JVM; the default is distribution Java 21. The contract uses isolated fake Montoya interfaces and sends no target traffic. It is not native Burp acceptance.

The official operator launcher is:

```sh
/path/to/HexBounty/deploy/kali-v10/launch-burp-operator.sh --check
/path/to/HexBounty/deploy/kali-v10/launch-burp-operator.sh
```

It uses `/usr/share/burpsuite/burpsuite.jar` from the Kali package with `/usr/lib/jvm/java-21-openjdk-amd64/bin/java`. This is the packaged Community installation, distinct from the user's Professional directory. It does not use the user's launcher or Java agents. It blocks duplicate Burp sessions and inherited JVM option variables. It preserves the existing `phase100-apps/burp-data` directory and does not accept an EULA or create licensing configuration.

When starting or restarting a session: close the existing Burp session normally, then run this official launcher. Complete any normal EULA/setup UI yourself. The developer extension class is `HexBountyBridge`; the launcher includes the corrected JAR in its classpath and requests loading that class. If adding the JAR manually, use Extensions → Installed → Add → Java and select the output path above. An existing Burp JVM cannot inherit a newly exported environment variable. The extension now uses the same private configuration path below when that variable is absent, so it can be loaded into an existing authorized session without restarting the JVM. An explicitly supplied invalid path fails closed; it does not fall back.

`HEXB_BURP_BRIDGE_CONFIG` defaults to `$HOME/.local/share/hexbounty/phase100-apps/burp.properties`. It must be an absolute, operator-owned regular file with mode 0600. Properties are `token` (32–256 URL-safe characters), `origin` (an explicitly owned `http://127.0.0.1:PORT` or HTTPS origin) and `port` (free listener port, 1024–65535). Keep credentials in this private file; never pass them on command lines or print them. Do not point the fixture origin at an unowned service. Add the same owned origin to Burp's normal target scope before history or Repeater acceptance.

Native acceptance completed on 2026-11-13 in the existing official Community JVM, using Java 25 to run Java-21-compatible bytecode. The GUI-loaded artifact is `$HOME/.local/share/hexbounty/phase100-build/hexbounty-burp-bridge-desktop-java21.jar`; the canonical launcher JAR above contains identical bytes. Both contain only the HexBounty application class, major 65. The older manually built `hexbounty-burp-bridge-java21.jar` bundled API classes and is not the accepted artifact.

The exact HTTP fixture scope uses host `^127\.0\.0\.1$`, port `^18771$`, and file `^/closure-080cb35e2b56$` in Burp advanced scope control. Native HTTP History recorded GET/200. An authenticated handoff created the Repeater tab without sending a network request; desktop automation then added `X-HexBounty-Closure: repeater`, clicked Send, and observed HTTP 200 with the fixture marker. Only that owned queued request was forwarded; unrelated pending traffic was preserved with interception enabled.

Clearing the extension's Loaded checkbox and confirming unload closed port 8556 and left zero bridge threads. Checking Loaded again recovered authenticated status, metadata and invalid-token rejection in the same PID/start-time/boot identity. No Burp JVM or worker restart was performed. Authentication-free/invalid-token status returns 403; sibling and suffix URLs outside the exact scope return 400 without network dispatch.

Initialization failures log the stage, exception class and extension source line without exception messages or private values. The observed desktop failure was `config_path`: the JVM lacked `HEXB_BURP_BRIDGE_CONFIG`. The deterministic private-file default repairs it while preserving absolute-path, no-symlink, private-permission, token, loopback and scope validation. Failed initialization closes allocated server/executor resources.

Duplicate-session detection continues to use `/proc/<pid>/exe`; the official launcher refuses another Burp session. No user Professional launcher, Java agent or licensing component is involved. Current screenshots, authenticated observations and regression results are in `docs/automatic-burp-evidence/` and `FINAL-UNIFIED-ACCEPTANCE.md`. Isolated Montoya contract tests remain separate from native acceptance.
