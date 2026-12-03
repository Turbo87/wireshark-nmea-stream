#!/usr/bin/env bash
# Builds a capture from each test case, decodes it with tshark, and compares
# the decode with the expected output. UPDATE=1 replaces the expected output.
#
# A test case is a text file in a transport directory. Each line is the
# payload of one packet. printf "%b" expands escapes such as \r and \n.
# Blank lines and lines that start with "#" are ignored. In tests/upper_pdu/,
# the prefix "@N " puts a packet on interface N. Packet n has the timestamp
# n seconds.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Keeps installed plugins and personal preferences out of the decode.
export HOME="$work/home"
export XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$HOME"

# The AppArmor profile of tshark on Ubuntu allows reads from /tmp but not
# from the checkout.
plugin="$work/nmea_stream.lua"
cp "$root/nmea_stream.lua" "$plugin"

# Writes the capture for test case $1 to $2.
build_capture() {
    local case_file=$1 output=$2 number=0 interface line
    rm -f "$work"/interface-*
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line || $line == \#* ]] && continue
        number=$((number + 1))
        interface=0
        if [[ $line =~ ^@([0-9]+)\ (.*)$ ]]; then
            interface=${BASH_REMATCH[1]}
            line=${BASH_REMATCH[2]}
        fi
        {
            echo "$number.000000"
            printf '%b' "$line" | od -Ax -tx1 -v
        } >>"$work/interface-$interface.txt"
    done <"$case_file"

    local dumps=() dump
    for dump in "$work"/interface-*.txt; do
        # text2pcap prints a separator line to stderr even with -q. Wireshark
        # 4.2 requires the link type for -P.
        if ! text2pcap -q -l 252 -t '%s.%f' -P nmea0183_stream "$dump" "${dump%.txt}.pcapng" >/dev/null 2>"$work/text2pcap.err"; then
            cat "$work/text2pcap.err" >&2
            return 1
        fi
        dumps+=("${dump%.txt}.pcapng")
    done
    mergecap -I none -w "$output" "${dumps[@]}" >/dev/null
}

# Decodes capture $1. Extra arguments go to tshark. The frame summary line
# differs between Wireshark versions, so only the frame number is kept.
decode() {
    local capture=$1
    shift
    tshark -n -r "$capture" -X lua_script:"$plugin" -V -O nmea0183_stream "$@" 2>"$work/stderr" |
        sed -E 's/^(Frame [0-9]+):.*/\1/'
    if [[ -s $work/stderr ]]; then
        cat "$work/stderr" >&2
        return 1
    fi
}

failures=0
for case_file in "$root"/tests/*/*.txt; do
    name=${case_file#"$root"/tests/}
    name=${name%.txt}
    expected=${case_file%.txt}.out
    actual="$work/actual.out"

    if ! build_capture "$case_file" "$work/capture.pcapng" ||
        ! decode "$work/capture.pcapng" >"$actual" ||
        ! decode "$work/capture.pcapng" -2 >"$work/two-pass.out"; then
        echo "FAIL $name: capture or decode failed"
        failures=$((failures + 1))
        continue
    fi

    if grep -q 'Lua Error' "$actual"; then
        grep 'Lua Error' "$actual"
        echo "FAIL $name: Lua error"
        failures=$((failures + 1))
    elif ! diff -u "$actual" "$work/two-pass.out" >&2; then
        echo "FAIL $name: two-pass decode differs"
        failures=$((failures + 1))
    elif [[ ${UPDATE:-} == 1 ]]; then
        cp "$actual" "$expected"
        echo "UPDATE $name"
    elif ! diff -u "$expected" "$actual"; then
        echo "FAIL $name"
        failures=$((failures + 1))
    else
        echo "ok $name"
    fi
done

if ((failures > 0)); then
    echo "$failures test(s) failed"
    exit 1
fi
