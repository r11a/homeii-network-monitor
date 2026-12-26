<p align="center"><img src="docs/brand/homeii-logo-premium.png" width="150" alt="HOMEii"></p>

# HOMEII NETWORK MONITOR PRO

**9.2.0** · Local monitoring for Home Assistant with an integrated Zabbix engine and PostgreSQL. Hebrew RTL and English, supported on AMD64 and ARM64.

[מדריך בעברית](DOCS.md) · [Release notes](CHANGELOG.md) · [Install in Home Assistant](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Fr11a%2Fhomeii-network-monitor)

## Network map and replay

On supported Alta APs, **Wi-Fi → Connect RF scan** uses an existing enabled site SSH identity on the HNM server. Verify the AP host fingerprint independently before pairing. A passive scan compares observed Wi-Fi signals across permitted non-DFS channel blocks at the current width. Results are advisory. HNM cannot change the AP channel. Optional six-hour scans run locally, one AP at a time.

Choose 24 hours, 7 days or 30 days to compare per-band overlap scores. Lower is better. The local history retains up to 720 aggregate scans per AP from the last 30 days, including the last available scan from 9.1. A recommendation requires the same alternative to score at least 30% and 12 points lower on every scan across at least 24 hours, with at least five readings spaced four or more hours apart. Missing readings, gaps over nine hours or changes in channel or width break the sequence. The graph range does not affect the decision. Sustained recommendations appear in Network alerts and the incident desk with existing notification settings.

Open **Network** as an administrator. Select an AP to inspect its observed switch port and PoE. LLDP identifies a neighbor, while a learned MAC path can include another switch. **Wi-Fi** shows per-band channel use, signal statistics, drops and suggested checks when supported. Three successive radio readings at or above 70% on the same channel trigger a utilization event. Signal warnings follow the device's RSSI threshold. These readings cannot establish physical obstructions. Radio settings remain unchanged.

In **Replay**, select an event, device or port and scrub the timeline to compare power, link state and radio conditions. Gaps indicate missing data. Recording starts on upgrade and runs locally with the monitoring worker. Up to one frame per minute per monitored network device is retained for up to 24 hours, with a combined 32 MiB limit on compressed frames and events. Replay excludes station lists and credentials.

## Upgrade safely

- **Existing 8.x preview** — Back up the installed app and update it in place. Keep its repository URL. The original internal slug preserves the installation, database and measurements. Do not install a second PRO instance.
- **7.x** — The previous release line has ended. Keep a full backup. Export devices and settings separately and review the import under Setup → Backup and transfer. The portable import excludes 7.x measurement history and credentials. Check coverage, alerts and dependent automations before retiring 7.x.
- **New installations** — Add `https://github.com/r11a/homeii-network-monitor` to the app store and install HOMEII NETWORK MONITOR PRO. Use Open Web UI. The first installation builds the image locally.

## Operations

- Open **Network** as an administrator to inspect switches, access points and client connections. Enable local SNMP collection for supported Aruba and Alta Labs equipment under **Services and metrics**. Available readings depend on the model and firmware.
- Review suggested identities, address changes and topology before applying updates. The local monitoring host uses its primary LAN interface and Supervisor metadata. Hardware details depend on host support.
- On trusted LANs, admins can opt in to following new IP changes for managed devices with a unique registered MAC under **Setup → Notifications**. Earlier proposals stay pending. Verified moves keep the Alta PoE key and original SSH server pin.
- Assign equipment to categories, choose a workspace, review incidents and export availability reports with measurement coverage.
- Review live video, recording and disk health independently. These checks need compatible telemetry from a recorder, controller, Home Assistant or a configured monitoring source.
- Full app backups briefly stop monitoring. Keep a recent backup off the monitored device.

## Install The Integration

1. Copy `custom_components/homeii_network_monitor` to `/config/custom_components/`.
2. Restart Home Assistant.
3. Open **Settings > Devices & services > Add integration**.
4. Search for **HOMEII NETWORK MONITOR PRO** and enter the add-on URL.

Ready-made cards and dashboards are available in [`examples/home_assistant`](examples/home_assistant/README.md).

## Development

```powershell
cd ui
npm install
npm run dev
npm test
npm run build
cd ..
python -m compileall app custom_components
python -m pytest tests -q
```

## Security

Network diagnostics can reach local infrastructure and should only be exposed through trusted Home Assistant access. Report vulnerabilities privately according to [SECURITY.md](SECURITY.md).

## License

HOMEii Network Monitor is available under the [MIT License](LICENSE).

<p align="center"><img src="docs/brand/homeii-logo-premium.png" width="84" alt="HOMEii mark"><br><sub>Designed and maintained by HOMEii.</sub></p>
