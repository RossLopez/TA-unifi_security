# Roadmap — TA-unifi_security

Companion app backlog: [unifi_security/docs/ROADMAP.md](https://github.com/RossLopez/unifi_security/blob/main/docs/ROADMAP.md).

## Splunkbase readiness

### Must-fix (AppInspect / Splunk Cloud)
- [x] `inputs.conf`: no input shipped; README documents an example `[udp://5555]` stanza for `local/` (Cloud disallows network inputs in apps).
- [x] Sourcetype naming: `ubiquiti:unifi`, `ubiquiti:unifi:cef`, `ubiquiti:unifi:ap`, `ubiquiti:unifi:switch` (Splunk vendor:product:technology convention). Avoids SC4S's `ubnt*` names, which the UniFi App for Splunk also uses.
- [x] `app.conf`: `[id]` stanza, `check_for_updates = true`, `is_configured` removed. `[triggers]` not needed (only Splunk-native conf files).
- [x] Author: Ross Lopez (`app.conf`, `app.manifest`).
- [x] `app.manifest` (`slim generate-manifest`) with target workloads: search heads + indexers.
- [x] Icons and logos in `static/` (`appIcon` 36/72, `appIconAlt` 36/72, `appLogo` 160x40/320x80); built by `scripts/build_icons.py`, 512px listing icon in `assets/`.
- [x] Support contact: GitHub Issues (README Support section, issue template). Repos must be public before the listing goes live.
- [x] LICENSE (Apache 2.0) and release notes.
- [x] Clean packaging (no `local/`, `local.meta`, hidden files; 644/755 perms; top dir == app id).
- [x] `splunk-appinspect inspect --mode precert --included-tags cloud` clean (AppInspect 4.3.1, 0.1.3). Re-run before every release.

### Ingestion portability
- [x] Transport-agnostic parsing: RFC3164 + RFC5424, with/without `<PRI>`, ISO8601 timestamps, single header (direct) vs relay double header, SC4S-forwarded events (0.3.0; tested on Splunk 10.4.2 in Docker through file, UDP, TCP and HEC inputs, not yet against a live SC4S).
- [x] Do not overwrite `host` when upstream (SC4S) already set it: events without a header keep it; `TRANSFORMS-unifi_host` can be switched off (0.3.0).
- [x] SC4S: document mapping its keys to the single entry sourcetype `ubiquiti:unifi` (0.3.0).
- [ ] Confirm the SC4S instructions against a running SC4S.
- [ ] Device coverage: UDM-SE, UDR, UCG-Ultra/Max, UXG, Cloud Key; U7 and other APs; zone-based firewall rule logs. (Done: no dependence on the `DreamMachinePro` token, USG-era firewall logs, old `MODEL,mac,vX.Y.Z` prefix.)
- [x] CEF event catalog: 73 Network / OS / Protect events from live data and public samples (0.3.0).
- [ ] Check the catalog against Ubiquiti's own SIEM event list; add UniFi Access.
- [ ] Timestamp handling: no-year/no-TZ syslog headers; document `TZ`.
- [x] CEF `_time` from `UNIFIutcTime` / Protect `timestamp` via `INGEST_EVAL` (0.2.5).
- [ ] Multi-firmware test matrix (UniFi Network 8.x–10.x, UniFi OS 3–5).
- [x] Document collection options: SC4S (recommended, enterprise/Cloud), rsyslog/syslog-ng -> file -> UF, direct UDP/TCP (single-instance labs).

### Compatibility
- [x] Supported Splunk versions: Enterprise 9.4–10.6, tested with [`unifi_security/scripts/compat_test.py`](https://github.com/RossLopez/unifi_security/blob/main/scripts/compat_test.py) (9.4.16, 10.0.11, 10.2.8, 10.4.2, 10.6.1).

### CIM accuracy
- [ ] Validate with pytest-splunk-addon / CIM Validator; declare supported CIM version.
- [ ] Network_Sessions `action` (`added`/`removed`) is not a CIM value.
- [x] `duration` from CEF is a string ("47d 18h") — converted to seconds (0.2.5).
- [ ] WiFi auth: `user` = client MAC is a stretch — document or move to custom eventtype.
- [ ] sudo as Authentication/privileged is debatable (Change / Endpoint?).
- [ ] `bytes` from iptables `LEN` is packet length, not session bytes.
- [ ] Scope `EVAL-dest = host` (applies to every `ubiquiti:unifi` event).
- [ ] Generic field names (`process`, `message`, `command`, `reason`) — prefix or confirm CIM-correct.
- [ ] `process` not extracted for rule logs without `kernel:` (the `[RULE] DESCR=` format has no process name).

### Listing / docs
- [x] README: supported devices/firmware, enabling UniFi SIEM integration, install-location table, sourcetype + CIM tables, troubleshooting (input stanza merge precedence).
- [ ] Sanitized samples + eventgen + pytest-splunk-addon configs.
- [x] Screenshots (`assets/screenshots/`, taken on `unifi_security/scripts/demo_data.py` data); trademark disclaimer; no Ubiquiti logos.

## Release history
- 0.3.0 — Parsing independent of the collection path (single / relay / ISO 8601 / RFC 5424 / no header); CEF event catalog 13 → 73 events with `evidence` column and `unknown` default; new eventtypes and CIM Change mapping; `unifi_protect_detection` narrowed to detections; interface, `dest`, `rule`, `action` and Protect sub-second time fixes; `check_regex.py` tests every sample in every transport shape.
- 0.2.5 — CEF 201 (IPS blocked) mapped to `unifi_ips_threat` / Intrusion_Detection; CEF `_time` from `UNIFIutcTime` / Protect `timestamp` (INGEST_EVAL; Protect detections timed at detection start); `duration` in seconds; USG-format firewall rule logs extracted and `-D`/`-R` rules count as blocked.
- 0.2.4 — README: the SIEM integration is under Integrations in UniFi Network's left sidebar.
- 0.2.3 — README: supported devices, where to install, sending logs from UniFi (SIEM, firewall traffic, device syslog) and troubleshooting.
- 0.2.2 — Documented supported Splunk versions: Enterprise 9.4–10.6, tested on each in Docker.
- 0.2.1 — Splunk Web icons and logos fill the whole square; Splunk 10 showed its blue icon background through the transparent rounded corners.
- 0.2.0 — Breaking: sourcetypes renamed `unifi:*` → `ubiquiti:unifi*`; README documents `rename` stanzas for data indexed by 0.1.x.
- 0.1.5 — Author set to Ross Lopez; added support details and a GitHub bug report template.
- 0.1.4 — Added app icons and logos (`static/`) and `scripts/build_icons.py`.
- 0.1.3 — AppInspect fixes: removed the shipped UDP input (breaking: create your own input), added `[id]` and `app.manifest`, removed `is_configured`, enabled update checks, removed example IPs from comments.
- 0.1.2 — Moved to its own repository; Apache 2.0 LICENSE included in the package; sanitized example values in config comments and samples.
- 0.1.1 — Fixed dynamic-key REPORT extractions (FORMAT cannot prefix `$1`); CEF fields now native `UNIFI*` names; stahtd via `spath()`; iptables via EXTRACT.
- 0.1.0 — Initial build (as TA-unifi).
