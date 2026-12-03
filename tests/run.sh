#!/usr/bin/env bash
# Builds a capture from each test case, decodes it with tshark, and compares
# the decode with the expected output in NAME.out. The script also decodes in
# two-pass mode. When that decode differs, NAME.2.out holds its expected
# output. UPDATE=1 replaces the expected output.
#
# A test case is a text file in a transport directory: upper_pdu, tcp, or udp.
# Each line is the payload of one packet. printf "%b" expands escapes such as
# \r and \n. Blank lines and lines that start with "#" are ignored, except
# that "#tshark ARGS" adds arguments to the tshark command line. Packet n has
# the timestamp n seconds.
#
# The prefix "@N " puts a packet in stream N. For upper_pdu, stream N is
# interface N. For tcp and udp, stream N goes from 192.0.2.1:10110 to
# 192.0.2.2:5000N.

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

# Writes the capture for test case $1 with transport $2 to $3.
build_capture() {
    local case_file=$1 transport=$2 output=$3 number=0 stream line
    rm -f "$work"/stream-*
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line || $line == \#* ]] && continue
        number=$((number + 1))
        stream=0
        if [[ $line =~ ^@([0-9]+)\ (.*)$ ]]; then
            stream=${BASH_REMATCH[1]}
            line=${BASH_REMATCH[2]}
        fi
        {
            echo "$number.000000"
            printf '%b' "$line" | od -Ax -tx1 -v
        } >>"$work/stream-$stream.txt"
    done <"$case_file"

    local dumps=() dump options merge_options
    for dump in "$work"/stream-*.txt; do
        stream=${dump##*/stream-}
        stream=${stream%.txt}
        case $transport in
        # Older text2pcap versions require the link type for -P.
        upper_pdu) options=(-l 252 -P nmea0183_stream) ;;
        tcp) options=(-4 "192.0.2.1,192.0.2.2" -T "10110,5000$stream") ;;
        udp) options=(-4 "192.0.2.1,192.0.2.2" -u "10110,5000$stream") ;;
        *)
            echo "unknown transport $transport" >&2
            return 1
            ;;
        esac
        # text2pcap prints a separator line to stderr even with -q.
        if ! text2pcap -q -t '%s.%f' "${options[@]}" "$dump" "${dump%.txt}.pcapng" >/dev/null 2>"$work/text2pcap.err"; then
            cat "$work/text2pcap.err" >&2
            return 1
        fi
        dumps+=("${dump%.txt}.pcapng")
    done

    # Upper PDU streams are interfaces. TCP and UDP streams share one.
    merge_options=(-I all)
    [[ $transport == upper_pdu ]] && merge_options=(-I none)
    mergecap "${merge_options[@]}" -w "$output" "${dumps[@]}" >/dev/null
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
    transport=${name%%/*}
    expected=${case_file%.txt}.out
    expected_two_pass=${case_file%.txt}.2.out
    actual="$work/actual.out"
    args=()
    while IFS= read -r line; do
        # shellcheck disable=SC2206 # The arguments are split on spaces.
        args+=(${line#\#tshark })
    done < <(grep '^#tshark ' "$case_file" || true)

    if ! build_capture "$case_file" "$transport" "$work/capture.pcapng" ||
        ! decode "$work/capture.pcapng" ${args[@]+"${args[@]}"} >"$actual" ||
        ! decode "$work/capture.pcapng" -2 ${args[@]+"${args[@]}"} >"$work/two-pass.out"; then
        echo "FAIL $name: capture or decode failed"
        failures=$((failures + 1))
        continue
    fi

    if grep -q 'Lua Error' "$actual"; then
        grep 'Lua Error' "$actual"
        echo "FAIL $name: Lua error"
        failures=$((failures + 1))
    elif [[ ${UPDATE:-} == 1 ]]; then
        cp "$actual" "$expected"
        if cmp -s "$actual" "$work/two-pass.out"; then
            rm -f "$expected_two_pass"
        else
            cp "$work/two-pass.out" "$expected_two_pass"
        fi
        echo "UPDATE $name"
    elif ! diff -u "$expected" "$actual"; then
        echo "FAIL $name"
        failures=$((failures + 1))
    elif [[ -f $expected_two_pass ]] && ! diff -u "$expected_two_pass" "$work/two-pass.out"; then
        echo "FAIL $name: two-pass decode"
        failures=$((failures + 1))
    elif [[ ! -f $expected_two_pass ]] && ! diff -u "$expected" "$work/two-pass.out"; then
        echo "FAIL $name: two-pass decode"
        failures=$((failures + 1))
    else
        echo "ok $name"
    fi
done

if ((failures > 0)); then
    echo "$failures test(s) failed"
    exit 1
fi
