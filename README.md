# wireshark-nmea-stream

A Wireshark plugin for NMEA 0183 data that arrives as a byte stream.

- Joins sentences that are split across packets.
- Decodes every sentence in a packet, not only the first.
- Works over TCP, UDP, and serial captures.

![Wireshark decodes a FLARM traffic target that crosses two TCP segments](screenshot.png)

## Install

The plugin needs Wireshark 4.4 or later, because it uses the built-in
`nmea0183` dissector.

Copy `nmea_stream.lua` to the personal Lua plugins folder. `tshark -G folders`
shows this folder, for example `~/.local/lib/wireshark/plugins/`. To use the
plugin once, run `tshark -X lua_script:nmea_stream.lua -r capture.pcapng`.

## Use

Wireshark selects the plugin in these cases:

- The plugin decodes the OpenVario TCP ports 4352 (variod to XCSoar) and 4353
  (sensord to variod) from the first packet.
- A heuristic finds NMEA 0183 over TCP and UDP. It accepts a conversation at
  the first packet with a sentence that has a correct checksum. Over TCP, that
  packet must also end with a complete sentence. Only a two-pass decode
  (`tshark -2`) also decodes the packets before it.
- "Decode As" offers the plugin for TCP and UDP ports. Use it to decode a
  conversation from its first packet.
- In an Upper PDU capture (`LINKTYPE_WIRESHARK_UPPER_PDU`), a packet selects
  the plugin with the dissector name `nmea0183_stream`.

Each direction of a TCP or UDP conversation is one stream. In an Upper PDU
capture, each direction of an interface is one stream. The pcapng packet flags
set the direction.

The plugin gives each complete standard sentence to the built-in `nmea0183`
dissector. It decodes the proprietary sentences in the list below and checks
their checksums. It shows other proprietary sentences as a list of fields.

Over TCP, Wireshark shows the reassembled segments of a sentence. For Upper PDU
and UDP, these filters find packets where a sentence crosses a packet boundary:

- `nmea0183_stream.partial`: the packet ends with an unfinished sentence.
- `nmea0183_stream.continued_from`: a sentence started in an earlier packet.

## Example

[`example.pcapng`](example.pcapng) holds eight minutes of a flight with two
TCP connections. `192.168.4.10:2000` sends the FLARM sentences, and
`192.168.4.11:2000` sends all other sentences. The heuristic finds both
connections.

## Proprietary sentences

The plugin decodes these proprietary sentences of [FLARM](https://flarm.com/),
[Garmin](https://www.garmin.com/), [LXNAV](https://lxnav.com/),
[OpenVario](https://www.openvario.org/), and
[Larus](https://github.com/larus-breeze) devices.

| Address | Sentence |
| --- | --- |
| `$PFLAU` | FLARM status and threat |
| `$PFLAA` | FLARM traffic target |
| `$PFLAE` | FLARM self-test result and errors |
| `$PFLAJ` | FLARM flight and IGC recording state |
| `$PFLAC` | FLARM configuration |
| `$PFLAV` | FLARM version |
| `$PFLAM` | FLARM messaging |
| `$PFLAL` | FLARM debug message |
| `$PGRMZ` | Garmin barometric altitude |
| `$LXWP0` | LXNAV flight data |
| `$LXWP1` | LXNAV device information |
| `$LXWP2` | LXNAV glide settings |
| `$LXWP3` | LXNAV vario settings |
| `$PLXVF` | LXNAV vario fast data |
| `$PLXVS` | LXNAV vario slow data |
| `$PLXV0` | LXNAV vario setting |
| `$PLXVC` | LXNAV command |
| `$PLXVTARG` | LXNAV navigation target |
| `$POV` | OpenVario sensor data, commands, and queries |
| `$PLARA` | Larus attitude |
| `$PLARB` | Larus battery and outside air |
| `$PLARD` | Larus air density |
| `$PLARF` | Larus firmware version |
| `$PLARS` | Larus setting |
| `$PLARV` | Larus vario, altitude, and airspeed |
| `$PLARW` | Larus wind |

The fields of a sentence are below `nmea0183_stream.<address>`. For example,
`nmea0183_stream.pflaa` finds all `$PFLAA` sentences, and
`nmea0183_stream.pflaa.id == "DD8F12"` finds the reports of one aircraft. Values
keep the units of the sentence.

The FLARM definitions follow the
[FLARM data port ICD (FTD-012)](https://www.flarm.com/wp-content/uploads/2024/04/FTD-012-Data-Port-Interface-Control-Document-ICD.pdf).
The OpenVario definitions follow the
[OpenVario protocol 1.5](https://github.com/Openvario/sensord/blob/master/OpenVario_Protocol.md),
and the Larus definitions follow the
[Larus NMEA protocol 0.1.6](https://github.com/larus-breeze/doc_larus/blob/master/documentation/Larus_NMEA_Protocol.md).

## Tests

`uv run pytest` builds a capture from each test case in `tests/`, decodes it
with `tshark`, and compares the result with the `.out` file. A `.2.out` file
holds the expected two-pass decode when it differs. The tests need
[uv](https://docs.astral.sh/uv/), `tshark`, `text2pcap`, and `mergecap`. Run
`UPDATE=1 uv run pytest` to replace the `.out` files.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
