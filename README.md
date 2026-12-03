# wireshark-nmea-stream

A Wireshark plugin for NMEA 0183 data that arrives as a byte stream.

- Joins sentences that are split across packets.
- Decodes every sentence in a packet, not only the first.
- Works over TCP, UDP, and serial captures.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
