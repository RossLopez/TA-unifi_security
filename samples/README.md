# Sample events

`udp5555_relay_format.log` — one event per format the add-on handles, **sanitized and partly reconstructed** from a real UDM Pro feed (IPs use RFC1918 / RFC5737 documentation ranges, MACs and names are fake). The first header (`<time> 192.168.1.5`) is the relay/receiver header seen in the reference environment; the second header is the device's own.

`cef_events.log` — more SIEM (CEF) events, one per event type, with invented values in the format of UniFi Network 11.1, UniFi OS 6.1 and UniFi Protect 7.4.

`device_events.log` — other device formats: sshd, USG and custom-zone firewall rule logs, a U7 AP and a gateway that uses the AP / switch prefix.

All three use the relay format; `scripts/check_regex.py` rewrites each event into the other header shapes (single header, ISO 8601, RFC 5424, SC4S), so those need no files of their own.

Gaps to fill: events captured from a live SC4S, other gateways (UDM-SE, UDR, UCG, UXG), CEF events marked `reported` in the catalog.
