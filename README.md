# GuardLite
Background protection for Windows: runs in the system tray, starts with Windows, watches Downloads / Desktop / Documents / Startup folder / Temp / USB drives, checks every new file (Windows Defender engine, hash blocklist, optional VirusTotal, double-extension detection), holds suspicious files in quarantine and asks you to **Block** or **Allow**.
**Not a replacement for Windows Defender** - it works alongside it.
## Build the EXE
Push to GitHub, then Actions > Build EXE > Run workflow (download from Artifacts), or push a tag like `v1.0` for a Release.
