-- NMEA 0183 byte stream dissector for Wireshark.
--
-- A packet can end in the middle of a sentence. Over TCP, the dissector uses
-- the TCP reassembly of Wireshark. For Upper PDU packets and UDP, the
-- dissector keeps the unfinished bytes of each stream and joins them with the
-- next packet of the same stream. Each direction of a TCP or UDP conversation
-- is one stream. For Upper PDU packets, each interface is one stream.
--
-- Upper PDU packets select the dissector with the dissector name
-- "nmea0183_stream". A heuristic finds NMEA 0183 over TCP and UDP. "Decode As"
-- also offers the dissector for TCP and UDP ports.
--
-- The dissector decodes the proprietary sentences in SENTENCES and shows
-- other proprietary sentences as a list of text fields. It gives standard
-- sentences to the built-in "nmea0183" dissector. Values keep the units of
-- the wire format.

set_plugin_info({
    version = "0.0.0",
    description = "NMEA 0183 byte stream dissector",
    repository = "https://github.com/Turbo87/wireshark-nmea-stream",
})

local proto = Proto("nmea0183_stream", "NMEA 0183 stream")

local f_lines = ProtoField.uint16("nmea0183_stream.lines", "Complete lines")
local f_continued = ProtoField.framenum("nmea0183_stream.continued_from", "Sentence starts in frame")
local f_partial = ProtoField.bytes("nmea0183_stream.partial", "Unfinished sentence")
local f_sentence = ProtoField.string("nmea0183_stream.sentence", "Sentence")
local f_fragment = ProtoField.string("nmea0183_stream.fragment", "Line without sentence start")
proto.fields = { f_lines, f_continued, f_partial, f_sentence, f_fragment }

local e_long_line = ProtoExpert.new("nmea0183_stream.long_line", "Unfinished sentence exceeds 1024 bytes",
    expert.group.MALFORMED, expert.severity.WARN)
local e_checksum = ProtoExpert.new("nmea0183_stream.bad_checksum", "Incorrect checksum",
    expert.group.CHECKSUM, expert.severity.WARN)
local e_no_checksum = ProtoExpert.new("nmea0183_stream.no_checksum", "Sentence has no checksum",
    expert.group.PROTOCOL, expert.severity.NOTE)
local e_bad_value = ProtoExpert.new("nmea0183_stream.bad_value", "Field value is not valid",
    expert.group.MALFORMED, expert.severity.WARN)
proto.experts = { e_long_line, e_checksum, e_no_checksum, e_bad_value }

local interface_id = Field.new("frame.interface_id")
local nmea0183 = Dissector.get("nmea0183")

local MAX_PENDING = 1024

---------------------------------------------------------------------------
-- Proprietary sentence definitions
---------------------------------------------------------------------------

-- Field kinds:
--   enum      decimal integer with names
--   double    decimal number, `extra` is the unit
--   code      text with names
local SENTENCES = {
    PGRMZ = { "Garmin barometric altitude", {
        { "altitude", "Altitude", "double" },
        { "unit", "Altitude unit", "code", { f = "Feet", F = "Feet", m = "Meters", M = "Meters" } },
        { "fix_dimension", "Fix dimension", "enum", { [1] = "No fix", [2] = "2D", [3] = "3D" } },
    } },
}

local function make_field(abbrev, label, kind, extra)
    if kind == "enum" then
        return ProtoField.uint8(abbrev, label, base.DEC, extra)
    elseif kind == "double" then
        return ProtoField.double(abbrev, extra and (label .. " [" .. extra .. "]") or label)
    else
        return ProtoField.string(abbrev, label)
    end
end

-- Registers the fields of each sentence below "nmea0183_stream.<address>",
-- so that a filter such as `nmea0183_stream.pgrmz` selects one sentence type.
for address, definition in pairs(SENTENCES) do
    local prefix = "nmea0183_stream." .. address:lower()
    definition.field = ProtoField.none(prefix, "$" .. address .. " " .. definition[1])
    table.insert(proto.fields, definition.field)
    for _, spec in ipairs(definition[2]) do
        spec.field = make_field(prefix .. "." .. spec[1], spec[2], spec[3], spec[4])
        table.insert(proto.fields, spec.field)
    end
end

local f_address = ProtoField.string("nmea0183_stream.proprietary.address", "Proprietary address")
local f_value = ProtoField.string("nmea0183_stream.proprietary.field", "Field")
table.insert(proto.fields, f_address)
table.insert(proto.fields, f_value)

---------------------------------------------------------------------------
-- Field decoding
---------------------------------------------------------------------------

local function number(text)
    if not text:match("^[+-]?%d*%.?%d*$") or not text:match("%d") then
        return nil
    end
    return tonumber(text)
end

-- Splits `body` into fields. Each field is { text, offset } with the offset
-- in the sentence buffer.
local function split_fields(body, body_offset)
    local fields = {}
    local start = 1
    while true do
        local comma = body:find(",", start, true)
        local stop = comma and comma - 1 or #body
        table.insert(fields, { body:sub(start, stop), body_offset + start - 1 })
        if not comma then
            return fields
        end
        start = comma + 1
    end
end

local function range_of(tvb, field)
    return tvb(field[2], #field[1])
end

local function invalid(item, text)
    item:add_proto_expert_info(e_bad_value, "Field value is not valid: " .. text)
end

-- Adds one field.
local function add_field(tree, tvb, spec, field)
    local text = field[1]
    local kind = spec[3]
    if text == "" then
        return
    end
    local range = range_of(tvb, field)

    if kind == "enum" then
        local value = number(text)
        if value and value >= 0 and value == math.floor(value) and value <= 0xFF then
            tree:add(spec.field, range, value)
        else
            invalid(tree:add(spec.field, range, 0):set_text(spec[2] .. ": " .. text), text)
        end
    elseif kind == "double" then
        local value = number(text)
        if value then
            tree:add(spec.field, range, value)
        else
            invalid(tree:add(spec.field, range, 0):set_text(spec[2] .. ": " .. text), text)
        end
    elseif kind == "code" then
        local item = tree:add(spec.field, range, text)
        local meaning = spec[4][text]
        if meaning then
            item:append_text(" (" .. meaning .. ")")
        end
    else
        tree:add(spec.field, range, text)
    end
end

local function xor_checksum(text)
    local sum = 0
    for i = 1, #text do
        sum = sum ~ text:byte(i)
    end
    return sum
end

-- Decodes one proprietary sentence below `item`. `line` is the sentence
-- without the line end. Returns false for a standard sentence.
local function decode_proprietary(tvb, line, item)
    local address = line:match("^%$(P%w+)")
    if not address then
        return false
    end

    local star = line:find("*", 1, true)
    local body_end = star and star - 1 or #line
    local declared = star and line:sub(star + 1, star + 2) or ""
    if declared ~= "" then
        local expected = string.format("%02X", xor_checksum(line:sub(2, body_end)))
        if declared:upper() ~= expected then
            item:add_proto_expert_info(e_checksum,
                "Incorrect checksum " .. declared .. ", expected " .. expected)
        end
    else
        item:add_proto_expert_info(e_no_checksum)
    end

    local address_end = line:find(",", 1, true)
    local fields = {}
    if address_end and address_end <= body_end then
        fields = split_fields(line:sub(address_end + 1, body_end), address_end)
    end

    local definition = SENTENCES[address]
    if not definition then
        item:add(f_address, tvb(1, #address), address)
        for _, field in ipairs(fields) do
            item:add(f_value, range_of(tvb, field), field[1])
        end
        return true
    end

    local subtree = item:add(definition.field, tvb(0, #line))
    local specs = definition[2]
    for index, field in ipairs(fields) do
        local spec = specs[index]
        if spec then
            add_field(subtree, tvb, spec, field)
        elseif field[1] ~= "" then
            subtree:add(f_value, range_of(tvb, field), field[1])
        end
    end
    return true
end

-- Decodes complete lines. `lines` holds { tvb, prefix_frame } entries.
local function decode_lines(lines, pinfo, tree, subtree)
    local names = {}
    for _, line in ipairs(lines) do
        local sentence_tvb = line[1]
        if line[2] then
            subtree:add(f_continued, line[2]):set_generated()
        end
        local text = sentence_tvb:raw():gsub("[\r\n]+$", "")
        if text:match("^[$!]") then
            local item = subtree:add(f_sentence, sentence_tvb(0, #text), text)
            if not decode_proprietary(sentence_tvb, text, item) then
                nmea0183:call(sentence_tvb, pinfo, tree)
            end
            table.insert(names, text:match("^[$!]([^,*]*)") or "?")
        elseif #text > 0 then
            subtree:add(f_fragment, sentence_tvb(0, #text), text)
            table.insert(names, "[fragment]")
        end
    end
    return names
end

local function set_columns(pinfo, names, unfinished)
    pinfo.cols.protocol = "NMEA 0183"
    if unfinished then
        table.insert(names, "[unfinished]")
    end
    pinfo.cols.info = table.concat(names, " ")
end

-- TCP path: TCP reassembles the segments. The dissector asks for more data
-- until the payload ends with a complete line.
local function dissect_reassembled(tvb, pinfo, tree)
    local raw = tvb:raw()
    local last_lf = raw:match(".*()\n")
    if not last_lf then
        if #raw > MAX_PENDING then
            local subtree = tree:add(proto, tvb())
            subtree:add_proto_expert_info(e_long_line)
            return tvb:len()
        end
        pinfo.desegment_offset = 0
        pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
        return tvb:len()
    end

    local subtree = tree:add(proto, tvb(0, last_lf))
    local lines = {}
    local start = 1
    while start <= last_lf do
        local lf = raw:find("\n", start, true)
        table.insert(lines, { tvb(start - 1, lf - start + 1):tvb() })
        start = lf + 1
    end
    subtree:add(f_lines, #lines):set_generated()
    set_columns(pinfo, decode_lines(lines, pinfo, tree, subtree), false)

    if last_lf < #raw then
        pinfo.desegment_offset = last_lf
        pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
    end
    return tvb:len()
end

-- Buffered path for Upper PDU and UDP. The dissector records the lines of
-- each frame when it first sees the frame in file order. tshark -2 can skip the dissector on its first pass. The
-- second pass is also in file order, so the dissector builds the records
-- there.

-- Per stream: unfinished bytes and the frame where they started.
local pending
-- Highest frame number with a record.
local last_number
-- Per frame: { lines = { { prefix, prefix_frame, offset, length } }, partial_offset, overflow }
local frames

function proto.init()
    pending = {}
    frames = {}
    last_number = 0
end

local tcp_stream = Field.new("tcp.stream")
local udp_stream = Field.new("udp.stream")

-- Identifies one direction of one byte stream.
local function stream_key(pinfo)
    local udp = udp_stream()
    if udp then
        return string.format("udp %d %s %d", udp(), tostring(pinfo.src), pinfo.src_port)
    end
    return string.format("interface %d", interface_id()())
end

local function record_frame(tvb, number, key)
    local raw = tvb:raw()
    local state = pending[key] or { bytes = "", frame = nil }
    local record = { lines = {} }
    local start = 1
    while true do
        local lf = raw:find("\n", start, true)
        if not lf then
            break
        end
        table.insert(record.lines, {
            prefix = state.bytes,
            prefix_frame = state.frame,
            offset = start - 1,
            length = lf - start + 1,
        })
        state = { bytes = "", frame = nil }
        start = lf + 1
    end
    if start <= #raw then
        record.partial_offset = start - 1
        state = { bytes = state.bytes .. raw:sub(start), frame = state.frame or number }
        if #state.bytes > MAX_PENDING then
            record.overflow = true
            state = { bytes = "", frame = nil }
        end
    end
    pending[key] = state
    frames[number] = record
    last_number = number
    return record
end

local function dissect_buffered(tvb, pinfo, tree)
    local number = pinfo.number
    local record = frames[number]
    if not record then
        if number <= last_number then
            return 0
        end
        record = record_frame(tvb, number, stream_key(pinfo))
    end

    local subtree = tree:add(proto, tvb())
    subtree:add(f_lines, #record.lines):set_generated()

    local lines = {}
    for _, line in ipairs(record.lines) do
        if #line.prefix == 0 then
            table.insert(lines, { tvb(line.offset, line.length):tvb() })
        else
            local joined = ByteArray.new(line.prefix, true)
            joined:append(tvb(line.offset, line.length):bytes())
            table.insert(lines, { joined:tvb("Joined sentence"), line.prefix_frame })
        end
    end
    local names = decode_lines(lines, pinfo, tree, subtree)

    if record.partial_offset then
        subtree:add(f_partial, tvb(record.partial_offset))
    end
    if record.overflow then
        subtree:add_proto_expert_info(e_long_line)
    end
    set_columns(pinfo, names, record.partial_offset ~= nil)
    return tvb:len()
end

function proto.dissector(tvb, pinfo, tree)
    if pinfo.can_desegment > 0 then
        return dissect_reassembled(tvb, pinfo, tree)
    end
    return dissect_buffered(tvb, pinfo, tree)
end

-- Accepts a TCP or UDP conversation when the payload holds a sentence with a
-- correct checksum. Later packets of the conversation go to the dissector
-- directly. Bytes before the first accepted packet are not decoded.
--
-- TCP does not allow reassembly in the heuristic call. Over TCP, the
-- heuristic therefore accepts only a packet that ends with a complete line.
-- After that packet, the TCP stream is at a sentence boundary.
local function heuristic(tvb, pinfo, tree)
    local raw = tvb:raw()
    if tcp_stream() and raw:sub(-1) ~= "\n" then
        return false
    end
    for body, declared in raw:gmatch("[$!]([%u%d][^$!\r\n]*)%*(%x%x)\r?\n") do
        if xor_checksum(body) == tonumber(declared, 16) then
            pinfo.conversation = proto
            proto.dissector(tvb, pinfo, tree)
            return true
        end
    end
    return false
end

proto:register_heuristic("tcp", heuristic)
proto:register_heuristic("udp", heuristic)
DissectorTable.get("tcp.port"):add_for_decode_as(proto)
DissectorTable.get("udp.port"):add_for_decode_as(proto)
