# VulnScan JetBrains plugin

IntelliJ Platform plugin sources under `src/main/java` + `plugin.xml`.

Build with a Gradle IntelliJ Platform plugin project (or copy into an existing plugin module). Runtime config:

- `VULNSCAN_API_URL` (default `http://localhost:8080`)
- `VULNSCAN_API_KEY`

Actions appear under **Tools → VulnScan: Scan Project (CODE)** / **Scan Secrets**.
