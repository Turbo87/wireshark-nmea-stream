-- NMEA 0183 byte stream dissector for Wireshark.
--
-- A packet can end in the middle of a sentence. The dissector keeps the
-- unfinished bytes of each stream and joins them with the next packet of the
-- same stream. For Upper PDU packets, each interface is one stream.
--
-- Upper PDU packets select the dissector with the dissector name
-- "nmea0183_stream". The dissector gives each complete sentence to the
-- built-in "nmea0183" dissector.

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
proto.experts = { e_long_line }

local interface_id = Field.new("frame.interface_id")
local nmea0183 = Dissector.get("nmea0183")

local MAX_PENDING = 1024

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
            subtree:add(f_sentence, sentence_tvb(0, #text), text)
            nmea0183:call(sentence_tvb, pinfo, tree)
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

-- The dissector records the lines of each frame when it first sees the frame
-- in file order. tshark -2 can skip the dissector on its first pass. The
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

-- Identifies one byte stream.
local function stream_key(pinfo)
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

function proto.dissector(tvb, pinfo, tree)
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
