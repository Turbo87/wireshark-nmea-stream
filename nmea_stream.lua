-- NMEA 0183 byte stream dissector for Wireshark.
--
-- A packet can end in the middle of a sentence. Over TCP, the dissector uses
-- the TCP reassembly of Wireshark. For Upper PDU packets and UDP, the
-- dissector keeps the unfinished bytes of each stream and joins them with the
-- next packet of the same stream. Each direction of a TCP or UDP conversation
-- is one stream. For Upper PDU packets, each direction of an interface is one
-- stream. Interface IDs are unique only inside a pcapng section.
--
-- Upper PDU packets select the dissector with the dissector name
-- "nmea0183_stream". The dissector owns the OpenVario TCP ports 4352 and 4353.
-- A heuristic finds NMEA 0183 over other TCP and UDP ports. "Decode As" also
-- offers the dissector for TCP and UDP ports.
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

local section_number = Field.new("frame.section_number")
local interface_id = Field.new("frame.interface_id")
local nmea0183 = Dissector.get("nmea0183")

local MAX_PENDING = 1024

---------------------------------------------------------------------------
-- Proprietary sentence definitions
---------------------------------------------------------------------------

local ALARM_LEVEL = { [0] = "No alarm", [1] = "Low (15-20 s to impact)",
    [2] = "Important (10-15 s to impact)", [3] = "Urgent (0-10 s to impact)" }
local ID_TYPE = { [0] = "Random", [1] = "ICAO", [2] = "FLARM" }
local AIRCRAFT_TYPE = { [0x0] = "Unknown", [0x1] = "Glider", [0x2] = "Tow plane",
    [0x3] = "Helicopter", [0x4] = "Skydiver", [0x5] = "Drop plane", [0x6] = "Hang glider",
    [0x7] = "Paraglider", [0x8] = "Piston aircraft", [0x9] = "Jet aircraft", [0xA] = "Unknown",
    [0xB] = "Balloon", [0xC] = "Airship", [0xD] = "UAV", [0xF] = "Static obstacle" }

-- Field kinds:
--   uint      decimal integer
--   enum      decimal integer with names
--   hexenum   hexadecimal integer up to FF with names
--   hexcode   hexadecimal integer up to FFFF with names
--   double    decimal number, `extra` is the unit
--   string    text
--   code      text with names
--   bool01    0 or 1
--   yn        Y or N
--   hextext   text encoded as hex digit pairs
--   lat, lon  [d]ddmm.mmmm and a hemisphere field, in signed degrees
--   values    all remaining fields as text
--
-- The FLARM definitions follow the FLARM data port ICD (FTD-012).
local SENTENCES = {
    PFLAU = { "FLARM status and threat", {
        { "rx_count", "Received devices", "uint" },
        { "tx_ok", "Transmission OK", "bool01" },
        { "gps_status", "GPS status", "enum", { [0] = "No fix", [1] = "3D fix, on ground", [2] = "3D fix, airborne" } },
        { "power_ok", "Power OK", "bool01" },
        { "alarm_level", "Alarm level", "enum", ALARM_LEVEL },
        { "relative_bearing", "Relative bearing", "double", "°" },
        { "alarm_type", "Alarm type", "hexenum", { [0x0] = "None", [0x2] = "Aircraft",
            [0x3] = "Obstacle", [0x4] = "Traffic advisory" } },
        { "relative_vertical", "Relative vertical", "double", "m" },
        { "relative_distance", "Relative distance", "double", "m" },
        { "id", "ID", "string" },
    } },
    PFLAA = { "FLARM traffic target", {
        { "alarm_level", "Alarm level", "enum", ALARM_LEVEL },
        { "relative_north", "Relative north", "double", "m" },
        { "relative_east", "Relative east", "double", "m" },
        { "relative_vertical", "Relative vertical", "double", "m" },
        { "id_type", "ID type", "enum", ID_TYPE },
        { "id", "ID", "string" },
        { "track", "Track", "double", "°" },
        { "turn_rate", "Turn rate", "double", "°/s" },
        { "ground_speed", "Ground speed", "double", "m/s" },
        { "climb_rate", "Climb rate", "double", "m/s" },
        { "aircraft_type", "Aircraft type", "hexenum", AIRCRAFT_TYPE },
        { "no_track", "No-track", "bool01" },
        { "source", "Source", "enum", { [0] = "FLARM", [1] = "ADS-B", [3] = "ADS-R", [4] = "TIS-B", [6] = "Mode-S" } },
        { "rssi", "RSSI", "double", "dBm" },
    } },
    PFLAE = { "FLARM self-test result and errors", {
        { "query_type", "Query type", "code", { R = "Request", A = "Answer" } },
        { "severity", "Severity", "enum", { [0] = "No error", [1] = "Information only",
            [2] = "Functionality may be reduced", [3] = "Fatal problem" } },
        { "error_code", "Error code", "hexcode", {
            [0x0] = "None", [0x11] = "Firmware expired", [0x12] = "Firmware update error",
            [0x21] = "Power", [0x22] = "UI error", [0x23] = "Audio error", [0x24] = "ADC error",
            [0x25] = "SD card error", [0x26] = "USB error", [0x27] = "LED error",
            [0x28] = "EEPROM error", [0x29] = "General hardware error",
            [0x2A] = "Transponder receiver Mode-C/S/ADS-B unserviceable",
            [0x2B] = "EEPROM error", [0x2C] = "GPIO error",
            [0x31] = "GPS communication", [0x32] = "Configuration of GPS module",
            [0x33] = "GPS antenna", [0x41] = "RF communication",
            [0x42] = "Another FLARM device with the same radio ID",
            [0x43] = "Wrong ICAO 24-bit address or radio ID", [0x51] = "Communication",
            [0x61] = "Flash memory", [0x71] = "Pressure sensor",
            [0x81] = "Obstacle database", [0x82] = "Obstacle database expired",
            [0x91] = "Flight recorder", [0x93] = "Engine-noise recording not possible",
            [0x94] = "Range analyzer", [0xA1] = "Configuration error",
            [0xB1] = "Invalid obstacle database license", [0xB2] = "Invalid IGC feature license",
            [0xB3] = "Invalid AUD feature license", [0xB4] = "Invalid ENL feature license",
            [0xB5] = "Invalid RFB feature license", [0xB6] = "Invalid TIS feature license",
            [0xF1] = "Other", [0x100] = "Generic error", [0x101] = "Flash file system error",
            [0x110] = "Failure updating firmware of external display",
            [0x120] = "Device is operated outside the designated region" } },
        { "message", "Message", "string" },
    } },
    PFLAJ = { "FLARM flight and IGC recording state", {
        { "query_type", "Query type", "code", { R = "Request", A = "Answer" } },
        { "flight_state", "Flight state", "enum", { [0] = "On ground", [1] = "In flight" } },
        { "flight_recorder_state", "Flight recorder state", "enum", { [0] = "Off",
            [1] = "Recording", [2] = "Barometric recording only" } },
        { "tisb_adsr_client_status", "TIS-B/ADS-R client status", "enum", {
            [0] = "TIS-B/ADS-R unavailable", [1] = "Receiving TIS-B/ADS-R service" } },
    } },
    PFLAC = { "FLARM configuration", {
        { "query_type", "Query type", "code", { R = "Read", S = "Set", A = "Answer" } },
        { "item", "Item", "string" },
        { "value", "Value", "values" },
    } },
    PFLAV = { "FLARM version", {
        { "query_type", "Query type", "code", { R = "Request", A = "Answer" } },
        { "hardware_version", "Hardware version", "string" },
        { "firmware_version", "Firmware version", "string" },
        { "obstacle_database_version", "Obstacle database version", "string" },
    } },
    PFLAM = { "FLARM messaging", {
        { "message_kind", "Message kind", "code", { U = "Unsolicited identity" } },
        { "id_type", "ID type", "enum", ID_TYPE },
        { "id", "ID", "string" },
        { "message_type", "Message type", "code", { AREG = "Registration",
            PNAME = "Pilot name", ATYPE = "Aircraft type", ACALL = "Callsign" } },
        { "identity", "Identity", "hextext" },
    } },
    -- decode_pflal() decodes the free-form text of $PFLAL.
    PFLAL = { "FLARM debug message", {} },
    -- decode_pov() decodes the type and value pairs of $POV.
    POV = { "OpenVario data", {} },
    PGRMZ = { "Garmin barometric altitude", {
        { "altitude", "Altitude", "double" },
        { "unit", "Altitude unit", "code", { f = "Feet", F = "Feet", m = "Meters", M = "Meters" } },
        { "fix_dimension", "Fix dimension", "enum", { [1] = "No fix", [2] = "2D", [3] = "3D" } },
    } },
    LXWP0 = { "LXNAV flight data", {
        { "logger_running", "Logger running", "yn" },
        { "true_airspeed", "True airspeed", "double", "km/h" },
        { "pressure_altitude", "Pressure altitude", "double", "m" },
        { "vario_1", "Vario sample 1", "double", "m/s" },
        { "vario_2", "Vario sample 2", "double", "m/s" },
        { "vario_3", "Vario sample 3", "double", "m/s" },
        { "vario_4", "Vario sample 4", "double", "m/s" },
        { "vario_5", "Vario sample 5", "double", "m/s" },
        { "vario_6", "Vario sample 6", "double", "m/s" },
        { "heading", "Heading", "double", "°" },
        { "wind_direction", "Wind direction", "double", "°" },
        { "wind_speed", "Wind speed", "double", "km/h" },
    } },
    LXWP1 = { "LXNAV device information", {
        { "product", "Product", "string" },
        { "serial", "Serial number", "string" },
        { "software_version", "Software version", "string" },
        { "hardware_version", "Hardware version", "string" },
        { "license", "License", "string" },
    } },
    LXWP2 = { "LXNAV glide settings", {
        { "mac_cready", "MacCready", "double", "m/s" },
        { "ballast", "Ballast overload factor", "double" },
        { "bugs", "Bugs", "double", "%" },
        { "polar_a", "Polar a", "double" },
        { "polar_b", "Polar b", "double" },
        { "polar_c", "Polar c", "double" },
        { "volume", "Volume", "double", "%" },
    } },
    LXWP3 = { "LXNAV vario settings", {
        { "altitude_offset", "Altitude offset", "double", "ft" },
        { "speed_command_mode", "Speed command mode", "enum", { [0] = "External switch",
            [1] = "Circling", [2] = "Airspeed" } },
        { "vario_filter", "Vario filter", "double", "s" },
        { "te_filter", "TE filter", "double", "s" },
        { "te_level", "TE level", "double", "%" },
        { "vario_average", "Vario average", "double", "s" },
        { "vario_range", "Vario range", "double" },
        { "speed_command_deadband", "Speed command dead band", "double", "m/s" },
        { "switch_mode", "Switch mode", "enum", { [0] = "Normal", [1] = "Inverted", [2] = "Taster" } },
        { "speed_command_switch_speed", "Speed command switch speed", "double", "km/h" },
        { "smart_diff", "Smart diff", "double", "m/s²" },
        { "glider_name", "Glider name", "string" },
        { "time_offset", "Time offset", "double", "h" },
    } },
    PLXVF = { "LXNAV vario fast data", {
        { "time", "Device time", "double", "s" },
        { "acceleration_x", "Acceleration X", "double", "g" },
        { "acceleration_y", "Acceleration Y", "double", "g" },
        { "acceleration_z", "Acceleration Z", "double", "g" },
        { "vario", "Vario", "double", "m/s" },
        { "indicated_airspeed", "Indicated airspeed", "double", "m/s" },
        { "pressure_altitude", "Pressure altitude", "double", "m" },
    } },
    PLXVS = { "LXNAV vario slow data", {
        { "outside_air_temperature", "Outside air temperature", "double", "°C" },
        { "mode", "Mode", "enum", { [0] = "Vario", [1] = "Speed command" } },
        { "supply_voltage", "Supply voltage", "double", "V" },
        { "igc_pressure_altitude", "IGC pressure altitude", "double", "m" },
        { "flap_position", "Flap position", "string" },
    } },
    PLXV0 = { "LXNAV vario setting", {
        { "setting", "Setting", "string" },
        { "direction", "Direction", "code", { R = "Read", W = "Write or answer" } },
        { "value", "Value", "values" },
    } },
    PLXVC = { "LXNAV command", {
        { "key", "Key", "string" },
        { "message_type", "Message type", "code", { R = "Read", W = "Write", A = "Answer",
            C = "Confirm", S = "Set" } },
        { "value", "Value", "values" },
    } },
    PLXVTARG = { "LXNAV navigation target", {
        { "name", "Name", "string" },
        { "latitude", "Latitude", "lat" },
        { "longitude", "Longitude", "lon" },
        { "elevation", "Elevation", "double", "m" },
    } },
    -- The Larus definitions follow the Larus NMEA protocol 0.1.6. Earlier
    -- versions send fewer trailing fields.
    PLARA = { "Larus attitude", {
        { "roll", "Roll", "double", "°" },
        { "pitch", "Pitch", "double", "°" },
        { "yaw", "Yaw (true heading)", "double", "°" },
    } },
    PLARB = { "Larus battery and outside air", {
        { "supply_voltage", "Supply voltage", "double", "V" },
        { "outside_air_temperature", "Outside air temperature", "double", "°C" },
        { "humidity", "Outside relative humidity", "double", "%" },
    } },
    PLARD = { "Larus air density", {
        { "air_density", "Air density", "double", "g/m³" },
        { "source", "Source", "code", { M = "Measured", E = "Estimated" } },
    } },
    PLARF = { "Larus firmware version", {
        { "firmware_version", "Firmware version", "string" },
    } },
    -- decode_plars() decodes the value with the unit of its parameter.
    PLARS = { "Larus setting", {
        { "source", "Source", "code", { L = "Larus", H = "Host" } },
        { "parameter", "Parameter", "code", { MC = "MacCready", BAL = "Ballast",
            BUGS = "Bugs", QNH = "QNH", CIR = "Flight mode" } },
    } },
    PLARV = { "Larus vario, altitude, and airspeed", {
        { "vario", "Vario", "double", "m/s" },
        { "average_vario", "Average vario", "double", "m/s" },
        { "pressure_altitude", "Pressure altitude", "double", "m" },
        { "true_airspeed", "True airspeed", "double", "km/h" },
        { "g_load", "G-load", "double", "g" },
    } },
    PLARW = { "Larus wind", {
        { "wind_direction", "Wind direction", "double", "°" },
        { "wind_speed", "Wind speed", "double", "km/h" },
        { "kind", "Kind", "code", { A = "Average", I = "Instantaneous" } },
        { "status", "Status", "code", { A = "Valid" } },
    } },
}

-- Returns the unit table of a double ProtoField. Degree units and percentages
-- follow the value without a space.
local function unit(symbol)
    local space = (symbol:match("^°") or symbol == "%") and "" or " "
    return { space .. symbol }
end

local function make_field(abbrev, label, kind, extra)
    if kind == "uint" then
        return ProtoField.uint32(abbrev, label)
    elseif kind == "enum" then
        return ProtoField.uint8(abbrev, label, base.DEC, extra)
    elseif kind == "hexenum" then
        return ProtoField.uint8(abbrev, label, base.HEX, extra)
    elseif kind == "hexcode" then
        return ProtoField.uint16(abbrev, label, base.HEX, extra)
    elseif kind == "double" then
        return ProtoField.double(abbrev, label, extra and unit(extra))
    elseif kind == "lat" or kind == "lon" then
        return ProtoField.double(abbrev, label, unit("°"))
    elseif kind == "bool01" or kind == "yn" then
        return ProtoField.bool(abbrev, label)
    else
        return ProtoField.string(abbrev, label)
    end
end

local function register_specs(prefix, specs)
    for _, spec in ipairs(specs) do
        spec.field = make_field(prefix .. "." .. spec[1], spec[2], spec[3], spec[4])
        table.insert(proto.fields, spec.field)
    end
end

-- Registers the fields of each sentence below "nmea0183_stream.<address>",
-- so that a filter such as `nmea0183_stream.pgrmz` selects one sentence type.
for address, definition in pairs(SENTENCES) do
    local prefix = "nmea0183_stream." .. address:lower()
    definition.field = ProtoField.none(prefix, "$" .. address .. " " .. definition[1])
    table.insert(proto.fields, definition.field)
    register_specs(prefix, definition[2])
end

local function axes(name, label, unit)
    return {
        { name .. ".x", label .. " X", "double", unit },
        { name .. ".y", label .. " Y", "double", unit },
        { name .. ".z", label .. " Z", "double", unit },
    }
end

local function polar(name, label)
    return {
        { name .. ".a", label .. " a", "double" },
        { name .. ".b", label .. " b", "double" },
        { name .. ".c", label .. " c", "double" },
    }
end

-- Values of each $POV datapoint type. The definitions follow the OpenVario
-- protocol 1.5. Humidity is from earlier versions and XCSoar still reads it.
local POV_VALUES = {
    E = { { "te_vario", "TE vario", "double", "m/s" } },
    e = { { "vario", "Uncompensated vario", "double", "m/s" } },
    H = { { "humidity", "Relative humidity", "double", "%" } },
    P = { { "static_pressure", "Static pressure", "double", "hPa" } },
    Q = { { "dynamic_pressure", "Dynamic pressure", "double", "Pa" } },
    R = { { "total_pressure", "Total pressure", "double", "hPa" } },
    S = { { "true_airspeed", "True airspeed", "double", "km/h" } },
    T = { { "temperature", "Temperature", "double", "°C" } },
    V = { { "battery_voltage", "Battery voltage", "double", "V" } },
    L = { { "g_load", "G-load", "double", "g" } },
    A = axes("acceleration", "Acceleration", "m/s²"),
    a = axes("unaligned_acceleration", "Unaligned acceleration", "m/s²"),
    G = axes("angular_rate", "Angular rate", "°/s"),
    g = axes("unaligned_angular_rate", "Unaligned angular rate", "°/s"),
}

local POV_SETTINGS = { MC = "MacCready", WL = "Wing load", BU = "Bugs",
    RPO = "Real polar", IPO = "Ideal polar" }
local POV_COMMAND = { "command", "Command", "code", { VU = "Vario volume up",
    VD = "Vario volume down", VM = "Mute vario", MC = "Set MacCready",
    WL = "Set wing load", BU = "Set bugs", RPO = "Real polar", IPO = "Ideal polar",
    NA = "Not available" } }
local POV_QUERY = { "query", "Query", "code", POV_SETTINGS }

-- Parameters of each $POV command.
local POV_COMMANDS = {
    MC = { { "command.mac_cready", "MacCready", "double", "m/s" } },
    WL = { { "command.wing_load", "Wing load factor", "double" } },
    BU = { { "command.bugs", "Bugs", "double" } },
    RPO = polar("command.real_polar", "Real polar"),
    IPO = polar("command.ideal_polar", "Ideal polar"),
    NA = { { "command.unavailable", "Unavailable setting", "code", POV_SETTINGS } },
}

register_specs("nmea0183_stream.pov", { POV_COMMAND, POV_QUERY })
for _, specs in pairs(POV_VALUES) do
    register_specs("nmea0183_stream.pov", specs)
end
for _, specs in pairs(POV_COMMANDS) do
    register_specs("nmea0183_stream.pov", specs)
end

-- Value of each $PLARS parameter.
local PLARS_VALUES = {
    MC = { "mac_cready", "MacCready", "double", "m/s" },
    BAL = { "ballast", "Ballast fraction", "double" },
    BUGS = { "bugs", "Bugs", "double", "%" },
    QNH = { "qnh", "QNH", "double", "hPa" },
    CIR = { "flight_mode", "Flight mode", "enum", { [0] = "Cruise", [1] = "Circling" } },
}
for _, spec in pairs(PLARS_VALUES) do
    register_specs("nmea0183_stream.plars", { spec })
end

local pflal_fields = {
    time = ProtoField.string("nmea0183_stream.pflal.time", "Time (UTC)"),
    message = ProtoField.string("nmea0183_stream.pflal.message", "Message"),
    config_key = ProtoField.string("nmea0183_stream.pflal.config.key", "Configuration key"),
    config_value = ProtoField.string("nmea0183_stream.pflal.config.value", "Configuration value"),
    own_id_type = ProtoField.uint8("nmea0183_stream.pflal.own_id.id_type", "Own ID type", base.DEC, ID_TYPE),
    own_id = ProtoField.string("nmea0183_stream.pflal.own_id.id", "Own ID"),
    state = ProtoField.int32("nmea0183_stream.pflal.power.state", "Power state"),
    level = ProtoField.int32("nmea0183_stream.pflal.power.level", "Power level"),
    battery = ProtoField.double("nmea0183_stream.pflal.power.battery", "Battery"),
    external_voltage = ProtoField.double("nmea0183_stream.pflal.power.external_voltage", "External voltage", unit("V")),
    temperature = ProtoField.double("nmea0183_stream.pflal.power.temperature", "Operating temperature", unit("°C")),
}
for _, field in pairs(pflal_fields) do
    table.insert(proto.fields, field)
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

local function coordinate(value, hemisphere)
    local magnitude = number(value)
    if not magnitude or magnitude < 0 then
        return nil
    end
    local degrees = math.floor(magnitude / 100)
    local result = degrees + (magnitude - degrees * 100) / 60
    if hemisphere == "N" or hemisphere == "E" then
        return result
    elseif hemisphere == "S" or hemisphere == "W" then
        return -result
    end
end

local function hex_text(value)
    if #value == 0 or #value % 2 ~= 0 or value:find("[^%x]") then
        return nil
    end
    return (value:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

local function invalid(item, text)
    item:add_proto_expert_info(e_bad_value, "Field value is not valid: " .. text)
end

-- Adds the field at `index`. Returns the number of consumed wire fields.
local function add_field(tree, tvb, spec, fields, index)
    local field = fields[index]
    local text = field[1]
    local kind = spec[3]
    if text == "" and kind ~= "lat" and kind ~= "lon" then
        return 1
    end
    local range = range_of(tvb, field)

    if kind == "uint" or kind == "enum" then
        local value = number(text)
        local max = kind == "enum" and 0xFF or 0xFFFFFFFF
        if value and value >= 0 and value == math.floor(value) and value <= max then
            tree:add(spec.field, range, value)
        else
            invalid(tree:add(spec.field, range, 0):set_text(spec[2] .. ": " .. text), text)
        end
    elseif kind == "hexenum" or kind == "hexcode" then
        local value = text:match("^%x+$") and tonumber(text, 16)
        if value and value <= (kind == "hexenum" and 0xFF or 0xFFFF) then
            local item = tree:add(spec.field, range, value)
            -- FLARM alarm types from 0x10 to 0xFF are Alert Zones.
            if spec[1] == "alarm_type" and value >= 0x10 then
                item:append_text(" (Alert Zone)")
            end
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
    elseif kind == "lat" or kind == "lon" then
        -- The value and its hemisphere field form one item.
        local hemisphere = fields[index + 1] or { "", field[2] + #text }
        if text == "" and hemisphere[1] == "" then
            return 2
        end
        local length = hemisphere[2] + #hemisphere[1] - field[2]
        local value = coordinate(text, hemisphere[1])
        local whole = tvb(field[2], length)
        if value then
            tree:add(spec.field, whole, value)
        else
            invalid(tree:add(spec.field, whole, 0):set_text(spec[2] .. ": " .. whole:string()), whole:string())
        end
        return 2
    elseif kind == "bool01" or kind == "yn" then
        local yes = kind == "yn" and "Y" or "1"
        local no = kind == "yn" and "N" or "0"
        if text == yes or text == no then
            tree:add(spec.field, range, text == yes)
        else
            invalid(tree:add(spec.field, range, false):set_text(spec[2] .. ": " .. text), text)
        end
    elseif kind == "code" then
        local item = tree:add(spec.field, range, text)
        local meaning = spec[4][text]
        if meaning then
            item:append_text(" (" .. meaning .. ")")
        end
    elseif kind == "hextext" then
        local decoded = hex_text(text)
        if decoded then
            tree:add(spec.field, range, decoded)
        else
            invalid(tree:add(spec.field, range, text), text)
        end
    elseif kind == "values" then
        for i = index, #fields do
            tree:add(spec.field, range_of(tvb, fields[i]), fields[i][1])
        end
        return #fields - index + 1
    else
        tree:add(spec.field, range, text)
    end
    return 1
end

-- Adds `specs` from the field at `index`. Returns the index after the last
-- consumed field.
local function add_specs(tree, tvb, specs, fields, index)
    for _, spec in ipairs(specs) do
        if index > #fields then
            break
        end
        index = index + add_field(tree, tvb, spec, fields, index)
    end
    return index
end

-- Decodes the source, parameter, and value of $PLARS. Returns the index of
-- the first field that it leaves undecoded.
local function decode_plars(tree, tvb, fields)
    local index = add_specs(tree, tvb, SENTENCES.PLARS[2], fields, 1)
    local value = fields[2] and PLARS_VALUES[fields[2][1]]
    if value then
        index = add_specs(tree, tvb, { value }, fields, index)
    end
    return index
end

-- Decodes the datapoints, commands, and queries of $POV. Returns the index of
-- the first field that it leaves undecoded. A command ends the sentence. The
-- value count of an unknown type is unknown, so the decoding stops there.
local function decode_pov(tree, tvb, fields)
    local index = 1
    while index <= #fields do
        local key = fields[index][1]
        if key == "?" then
            for i = index + 1, #fields do
                add_field(tree, tvb, POV_QUERY, fields, i)
            end
            return #fields + 1
        elseif key == "C" then
            local command = fields[index + 1]
            local params = command and POV_COMMANDS[command[1]] or {}
            return add_specs(tree, tvb, { POV_COMMAND, table.unpack(params) }, fields, index + 1)
        elseif POV_VALUES[key] then
            index = add_specs(tree, tvb, POV_VALUES[key], fields, index + 1)
        else
            return index
        end
    end
    return index
end

-- Decodes the text of $PFLAL. FLARM devices send configuration changes, the
-- own ID, and power state in this sentence. Other text shows as a message.
local function decode_pflal(tree, tvb, fields)
    local field = fields[1]
    if not field then
        return
    end
    local text, offset = field[1], field[2]
    local f = pflal_fields
    local time = text:match("^(%d%d)(%d%d)(%d%d)")
    if not time then
        tree:add(f.message, range_of(tvb, field), text)
        return
    end
    local hh, mm, ss = text:sub(1, 2), text:sub(3, 4), text:sub(5, 6)
    tree:add(f.time, tvb(offset, 6), hh .. ":" .. mm .. ":" .. ss)
    local payload = text:sub(7)
    local payload_offset = offset + 6
    local function sub(from, to)
        return tvb(payload_offset + from - 1, to - from + 1)
    end

    local key_start, key_stop, value_start = payload:match("^07()%S+()%s()")
    if key_start then
        tree:add(f.config_key, sub(key_start, key_stop - 1), payload:sub(key_start, key_stop - 1))
        if value_start <= #payload then
            tree:add(f.config_value, sub(value_start, #payload), payload:sub(value_start))
        end
        return
    end

    local type_start, id_type, id_start, id = payload:match("^ID%s+()(%d+)%s+()(%S+)")
    if type_start then
        tree:add(f.own_id_type, sub(type_start, type_start + #id_type - 1), tonumber(id_type))
        tree:add(f.own_id, sub(id_start, id_start + #id - 1), id)
        return
    end

    local state, level, battery, external, temperature = payload:match(
        "^%s*39%s+PWR%s+STATE%s+(%-?%d+)%s+LVL%s+(%-?%d+)%s+BAT%s+(%S+)%s+EXT%s+(%S+)%s+TEMP%s+(%S+)")
    if state and number(battery) and number(external) and number(temperature) then
        local whole = sub(1, #payload)
        tree:add(f.state, whole, tonumber(state))
        tree:add(f.level, whole, tonumber(level))
        tree:add(f.battery, whole, number(battery))
        tree:add(f.external_voltage, whole, number(external))
        tree:add(f.temperature, whole, number(temperature))
        return
    end

    if #payload > 0 then
        tree:add(f.message, sub(1, #payload), payload)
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
    -- LXNAV devices send $LXWPn without the "P" of a proprietary sentence.
    local address = line:match("^%$(P%w+)") or line:match("^%$(LXWP%d)")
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
    if address == "PFLAL" then
        decode_pflal(subtree, tvb, fields)
        return true
    end
    local index
    if address == "POV" then
        index = decode_pov(subtree, tvb, fields)
    elseif address == "PLARS" then
        index = decode_plars(subtree, tvb, fields)
    else
        index = add_specs(subtree, tvb, definition[2], fields, 1)
    end
    for i = index, #fields do
        if fields[i][1] ~= "" then
            subtree:add(f_value, range_of(tvb, fields[i]), fields[i][1])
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
-- each frame when it first sees the frame in file order. The first pass of
-- tshark -2 can skip the dissector or call it without field values. The second
-- pass is also in file order, so the dissector builds the records there.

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

local frame_number = Field.new("frame.number")
local tcp_stream = Field.new("tcp.stream")
local udp_stream = Field.new("udp.stream")

-- Identifies one direction of one byte stream.
local function stream_key(pinfo)
    local udp = udp_stream()
    if udp then
        return string.format("udp %d %s %d", udp(), tostring(pinfo.src), pinfo.src_port)
    end
    return string.format("section %d interface %d direction %d",
        section_number()(), interface_id()(), pinfo.p2p_dir)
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
        if number <= last_number or not frame_number() then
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

-- OpenVario: variod serves XCSoar on 4352, sensord serves variod on 4353.
DissectorTable.get("tcp.port"):add("4352,4353", proto)
