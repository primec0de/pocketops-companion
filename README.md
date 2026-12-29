# Sentinel companion

A small [MCP](https://modelcontextprotocol.io) server that lets an AI agent such as
[Hermes](https://github.com/NousResearch/hermes-agent) run **passive** Wi-Fi and Bluetooth
scans through a LilyGO T-Dongle-C5, and see what changed since earlier scans. The dongle
runs either [Sentinel](https://github.com/primec0de/tdongle-sentinel) firmware (over USB) or
Biscuit (over Bluetooth).

```
Hermes ──MCP──► server.py ──USB────────► C5 (Sentinel)
                          └─Bluetooth──► C5 (Biscuit)
```

| Tool | Does |
| --- | --- |
| `scan_wifi` | Access points on 2.4 / 5 GHz, plus new ones, security changes and alerts |
| `scan_bluetooth` | Nearby devices, names not seen before, and item trackers such as AirTags that stay nearby |
| `scan_stations` | Client devices seen talking to known access points, grouped by network, plus devices new to your own networks and devices new to the neighbourhood, with 24-hour counts (run `scan_wifi` first). The first run only learns; devices with random addresses are flagged, since a phone that rotates its address looks new each time |
| `analyze_channels` | Packets per second and strongest source on each channel in a fixed list, to help pick a router channel |
| (screen) | With Sentinel 0.5+, each scan also updates the C5's screen: counts and the 8 newest alerts from the last 24 hours. Results say `screen: updated`, `no screen` or why not |
| `scan_zigbee` | Zigbee and Thread networks, plus new ones (Sentinel firmware only) |
| `test_pmf` | Client-targeted 802.11w/PMF check on one of your compiled-in own devices (AP-source spoofed by the firmware allowlist; brief interruption, manual only, gated by the C5's own kick switch from 0.10.0). Sentinel 0.9.0+ |
| `kick_client` | Disconnect one of your approved own devices (`iphone`, `nest-mini`) by name, via its own AP. Needs the firmware allowlist AND the C5's on-screen "Kick devices" switch turned on; brief interruption, manual only. Sentinel 0.10.0+ |
| `test_calibrate` | Inject known deauth frames at your own AP and count what the C5's own receiver hears, to check the attack detector end to end (Sentinel 0.8.1+) |
| `learn_hidden` | Learn hidden network names from phones' probe requests, without transmitting (Sentinel 0.7.0+) |
| `test_deauth` | Send 1-10 directed deauth frames to one of your own access points, as a transmit self-test with ACK proof. No client is addressed, so nothing disconnects. Firmware decides the target (Sentinel 0.7.0+) |
| `scan_attacks` | Deauthentication floods against your networks, and access points announcing several names (evil twins using your network's name, karma access points). Receive-only; alerts once per attack per 6 hours (Sentinel 0.6.0+) |
| `c5_status` | Is the C5 connected and answering? |

## Install (Raspberry Pi OS 64-bit, Python 3.11+)

With Biscuit, the C5 only needs USB power; data travels over Bluetooth. Close the Biscuit
phone app, because only one device can connect at a time.

```bash
git clone https://github.com/primec0de/sentinel-companion.git ~/sentinel-companion
cd ~/sentinel-companion
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Add this to `~/.hermes/config.yaml`, under the existing `mcp_servers:` if there is one.
Use full paths, and your own C5's address and network names:

```yaml
mcp_servers:
  sentinel-companion:
    command: "/home/YOU/sentinel-companion/.venv/bin/python"
    args: ["/home/YOU/sentinel-companion/server.py"]
    env:
      BISCUIT_ADDRESS: "AA:BB:CC:DD:EE:FF"
      WATCH_SSIDS: "My Network,My Network-5G"
```

Then run `hermes mcp test sentinel-companion` and start a new session.

| Setting | Meaning |
| --- | --- |
| `SENTINEL_PORT` | For Sentinel firmware: the C5's port under `/dev/serial/by-id/`. When set, Biscuit is not used |
| `BISCUIT_ADDRESS` | For Biscuit firmware: the C5's Bluetooth address; no other device is contacted |
| `WATCH_SSIDS` | Your own networks, comma-separated. Changes to these raise `alerts` |
| `ROUTER_DEVICES` | Optional JSON file with the router's DHCP leases and neighbours, to name devices on your networks. Format in `devices.py` |
| `DEVICE_NAMES` | Optional JSON file of your own names by IP address |
| `KNOWN_DEVICES` | Optional JSON file of your own devices by address, `{"aa:bb:cc:dd:ee:ff": "Living room TV"}`. They are named in scans and never reported as new, even with no router lease |
| `TRACKER_MIN_RSSI` | Optional. Weakest signal, in dBm, for a tag to count as lingering (default -60). Lower it to catch tags further away, at the cost of neighbours' tags |
| `COMPANION_STATE` | History folder. Default `~/.local/state/sentinel-companion` |

Find the address with `bluetoothctl --timeout 12 scan le`.

## Good to know

- The first scan only sets the baseline. Weak networks drift in and out, so expect some
  "new" ones for the first few days. `alerts` is the part to act on.
- Delete `history.json` in the history folder to start over.
- History includes neighbours' network names. Keep it private.

## Background scans

`watch.py` runs the same scans from cron and sends new alerts at once, so they do
not wait for a chat session:

```
*/10 * * * * /path/to/.venv/bin/python /path/to/watch.py --env ~/.config/sentinel/watch.env
```

Every run: `scan_wifi`, `scan_bluetooth`, `scan_stations`; `scan_zigbee` and passive radio-health history run at most hourly by default. Set `WATCH_RADIO_HEALTH_MINUTES=0` to disable channel sampling; a positive value changes its cadence. Radio-health history records packets per second and the strongest observed source per channel; it does not identify clients or measure internet connectivity. C5 firmware/IDF version, reset reason, uptime, free heap and capabilities are included in `STATUS_FILE` when the status command answers.
Alerts go to Telegram and/or any command you set, each once, and to the C5's screen.
After 3 failed runs in a row it says the C5 is not answering, and says when it is back.
It shares the scan lock with the tools, and skips a run if the last one is still going.
Settings are in the docstring of `watch.py`. With `STATUS_FILE` it writes a JSON
summary (counts, recent alerts, errors and C5 diagnostics) that a dashboard can read.

## Safety

- With Sentinel, `scan_bluetooth` asks devices for their names, which transmits Bluetooth scan
  requests. Pass `names: false` to only listen. The other scans never transmit.
- With Biscuit, only fixed listen-only commands can be sent: `scanap`, `sniffbt`, `scansta`, `channelanalyze`,
  `stopscan`, clock sync, and `channel -s N` with N from a fixed list. Every command passes an
  allow-list check before it is sent. Biscuit also has
  transmit and attack commands; there is deliberately no way to pass command text through.
- Network and device names are written by strangers and could try to instruct the agent.
  They are cleaned, shortened and labelled untrusted, which reduces that risk but cannot
  remove it. Don't give the same agent unattended shell access or control of PocketOps'
  keyboard.

## Tests

```bash
.venv/bin/pip install pytest && .venv/bin/python -m pytest tests
```
