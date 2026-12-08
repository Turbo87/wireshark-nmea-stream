"""Builds a capture from each test case, decodes it with tshark, and compares
the decode with the expected output in NAME.out. Each case is also decoded in
two-pass mode. When that decode differs, NAME.2.out holds its expected output.
UPDATE=1 replaces the expected output.

A test case is a text file in a transport directory: upper_pdu, tcp, or udp.
Each line is the payload of one packet, with escapes such as \\r and \\n. Blank
lines and lines that start with "#" are ignored, except that "#tshark ARGS"
adds arguments to the tshark command line and "#port N" sets the source port
for tcp and udp. Packet n has the timestamp n seconds.

The prefix "@N " puts a packet in stream N. For upper_pdu, stream N is
interface N. For tcp and udp, stream N goes from 192.0.2.1 to 192.0.2.2:5000N.
The source port is 10110 unless "#port" sets it.

The prefix "@N< " marks an inbound packet and "@N> " an outbound packet. A
stream marks all of its packets or none. The line "#section" starts a new
pcapng section.
"""

import os
import re
import shlex
import shutil
import subprocess
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

import pytest

TESTS = Path(__file__).parent
PLUGIN = TESTS.parent / "nmea_stream.lua"
CASES = sorted(TESTS.glob("*/*.txt"))
STREAM_PREFIX = re.compile(r"@(\d+)([<>]?) (.*)")
FRAME_SUMMARY = re.compile(rb"^(Frame \d+):.*?( \((?:in|out)bound\))?$", re.MULTILINE)


@dataclass
class Packet:
    number: int
    # "<" for inbound, ">" for outbound, or "" for no direction.
    direction: str
    payload: bytes


@dataclass
class Scenario:
    # One entry per pcapng section, with packets keyed by stream.
    sections: list[dict[int, list[Packet]]] = field(
        default_factory=lambda: [defaultdict(list)]
    )
    tshark_args: list[str] = field(default_factory=list)
    port: int = 10110


@dataclass
class Tools:
    env: dict[str, str]
    plugin: Path

    def run(self, *command: str | Path) -> None:
        # text2pcap prints a separator line to stderr even with -q, so only
        # the exit status counts.
        result = subprocess.run(command, capture_output=True, env=self.env)
        stderr = result.stderr.decode()
        assert result.returncode == 0, f"{command[0]} failed:\n{stderr}"

    def decode(self, capture: Path, *args: str) -> str:
        command = [
            "tshark", "-n", "-r", capture, "-X", f"lua_script:{self.plugin}",
            "-V", "-O", "nmea0183_stream", *args,
        ]
        result = subprocess.run(command, capture_output=True, env=self.env)
        stderr = result.stderr.decode()
        assert result.returncode == 0 and not stderr, f"tshark failed:\n{stderr}"
        # The frame summary line differs between Wireshark versions, so only
        # the frame number and the direction are kept.
        return FRAME_SUMMARY.sub(rb"\1\2", result.stdout).decode()


@pytest.fixture(scope="session")
def tools(tmp_path_factory: pytest.TempPathFactory) -> Tools:
    work = tmp_path_factory.mktemp("tools")

    # Keeps installed plugins and personal preferences out of the decode.
    home = work / "home"
    home.mkdir()
    env = {**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config")}

    # The AppArmor profile of tshark on Ubuntu allows reads from /tmp but not
    # from the checkout.
    plugin = work / PLUGIN.name
    shutil.copy(PLUGIN, plugin)

    return Tools(env, plugin)


def parse_scenario(path: Path) -> Scenario:
    scenario = Scenario()
    number = 0
    for line in path.read_bytes().decode().split("\n"):
        if line.startswith("#tshark "):
            scenario.tshark_args += shlex.split(line.removeprefix("#tshark "))
        if line.startswith("#port "):
            scenario.port = int(line.removeprefix("#port "))
        if line == "#section":
            scenario.sections.append(defaultdict(list))
        if not line or line.startswith("#"):
            continue
        number += 1
        stream, direction = 0, ""
        if match := STREAM_PREFIX.fullmatch(line):
            stream, direction, line = int(match[1]), match[2], match[3]
        payload = line.encode().decode("unicode_escape").encode("latin-1")
        scenario.sections[-1][stream].append(Packet(number, direction, payload))
    return scenario


def hex_dump(packets: list[Packet]) -> str:
    markers = {"<": "I ", ">": "O ", "": ""}
    lines = []
    for packet in packets:
        lines.append(f"{markers[packet.direction]}{packet.number}.000000")
        for offset in range(0, len(packet.payload), 16):
            lines.append(f"{offset:06x} {packet.payload[offset:offset + 16].hex(' ')}")
    return "\n".join(lines) + "\n"


def build_capture(
    tools: Tools, scenario: Scenario, transport: str, work: Path
) -> Path:
    # A pcapng file with several sections is a concatenation of pcapng files.
    capture = work / "capture.pcapng"
    with capture.open("wb") as file:
        for index, streams in enumerate(scenario.sections):
            section_work = work / f"section-{index}"
            section_work.mkdir()
            section = build_section(tools, scenario.port, streams, transport, section_work)
            file.write(section.read_bytes())
    return capture


def build_section(
    tools: Tools, port: int, streams: dict[int, list[Packet]], transport: str, work: Path
) -> Path:
    dumps = []
    for stream, packets in sorted(streams.items()):
        match transport:
            # Older text2pcap versions require the link type for -P.
            case "upper_pdu":
                options = ["-l", "252", "-P", "nmea0183_stream"]
            case "tcp":
                options = ["-4", "192.0.2.1,192.0.2.2", "-T", f"{port},5000{stream}"]
            case "udp":
                options = ["-4", "192.0.2.1,192.0.2.2", "-u", f"{port},5000{stream}"]
            case _:
                pytest.fail(f"unknown transport {transport}")
        if any(packet.direction for packet in packets):
            assert all(packet.direction for packet in packets)
            options.append("-D")
        text = work / f"stream-{stream}.txt"
        text.write_text(hex_dump(packets))
        dump = text.with_suffix(".pcapng")
        tools.run("text2pcap", "-q", "-t", "%s.%f", *options, text, dump)
        dumps.append(dump)

    # Upper PDU streams are interfaces. TCP and UDP streams share one.
    interfaces = "none" if transport == "upper_pdu" else "all"
    section = work / "section.pcapng"
    tools.run("mergecap", "-I", interfaces, "-w", section, *dumps)
    return section


@pytest.mark.parametrize(
    "path",
    CASES,
    ids=[path.relative_to(TESTS).with_suffix("").as_posix() for path in CASES],
)
def test_decode(path: Path, tools: Tools, tmp_path: Path) -> None:
    scenario = parse_scenario(path)
    capture = build_capture(tools, scenario, path.parent.name, tmp_path)
    one_pass = tools.decode(capture, *scenario.tshark_args)
    two_pass = tools.decode(capture, "-2", *scenario.tshark_args)

    assert "Lua Error" not in one_pass
    assert "Lua Error" not in two_pass

    expected = path.with_suffix(".out")
    expected_two_pass = path.with_suffix(".2.out")

    if os.environ.get("UPDATE") == "1":
        expected.write_bytes(one_pass.encode())
        if two_pass == one_pass:
            expected_two_pass.unlink(missing_ok=True)
        else:
            expected_two_pass.write_bytes(two_pass.encode())
        return

    assert one_pass == expected.read_bytes().decode()
    if not expected_two_pass.exists():
        expected_two_pass = expected
    assert two_pass == expected_two_pass.read_bytes().decode(), "two-pass decode"
