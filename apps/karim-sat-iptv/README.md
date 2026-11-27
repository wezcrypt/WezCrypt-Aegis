# KARIM SAT – IPTV Player (Android phone / tablet / Android TV)

Original Xtream‑Codes / M3U IPTV player (Kotlin + Media3/ExoPlayer + FFmpeg audio).

* Login with **server + username + password**, or paste the full `get.php?username=…&password=…` link (fields are filled automatically), or any plain M3U URL.
* Several saved playlists, opens the last one automatically (like IBO / BOB players).
* Live TV, Movies (VOD) and Series (seasons / episodes), categories, search, favorites (long‑press).
* Player: MPEG‑TS or HLS live, auto‑reconnect, short EPG (now / next), audio & subtitle track selection, aspect ratio, resume for movies/episodes, next episode autoplay.
* Phone: swipe up/down to change channel. TV remote: ▲/▼ or CH+/CH‑ to zap, ◀/▶ to seek, OK for controls.
* Responsive layouts (portrait / landscape / tablets / TV) and Leanback launcher banner. Arabic + English UI.

## Build
The APK is built by GitHub Actions (`.github/workflows/karim-sat-apk.yml`) and uploaded as the
`KarimSat-IPTV-apk` artifact. Locally: `gradle assembleRelease` with an Android SDK installed.

`app-universal-release.apk` runs on every device; the per‑ABI APKs are smaller.

Without signing secrets the APK is signed with a key generated during the CI run, which changes between runs (an
update then needs uninstalling first). Add the repository secrets `KEYSTORE_BASE64`,
`KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD` for a stable release signature.
