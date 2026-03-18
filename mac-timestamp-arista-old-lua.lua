-- Wireshark post-dissector for Arista MAC Timestamp
-- Arista switches with "mac timestamp replace source-mac" overwrite
-- the 6-byte source MAC address with a 48-bit UTC timestamp:
--   Bytes 0-1: Seconds (16-bit, big-endian, lower 16 bits of epoch)
--   Bytes 2-5: Nanoseconds (32-bit, big-endian)
-- Full epoch seconds are reconstructed using the pcap capture timestamp.
-- For Lua 5.1+ (uses arithmetic instead of bitwise operators).
do
    local mac_ts = Proto("arista.mactimestamp", "Arista MAC Timestamp")

    local f_seconds     = ProtoField.uint16("arista.mactimestamp.seconds", "Seconds (raw 16-bit)", base.DEC)
    local f_nanoseconds = ProtoField.uint32("arista.mactimestamp.nanoseconds", "Nanoseconds", base.DEC)
    local f_timestamp   = ProtoField.absolute_time("arista.mactimestamp.timestamp", "Timestamp")
    local f_iso8601     = ProtoField.string("arista.mactimestamp.iso8601", "ISO-8601 Timestamp")
    mac_ts.fields = { f_seconds, f_nanoseconds, f_timestamp, f_iso8601 }

    local eth_src = Field.new("eth.src")

    register_postdissector(mac_ts, true)

    local function format_iso8601(epoch_seconds, nanoseconds)
        local date_str = os.date("!%Y-%m-%dT%H:%M:%S", epoch_seconds)
        return date_str .. string.format(".%09dZ", nanoseconds)
    end

    function mac_ts.dissector(buf, pinfo, tree)
        local finfo = eth_src()
        if not finfo then return end

        local offset = finfo.offset
        local seconds_raw = buf(offset, 2):uint()
        local nanoseconds = buf(offset + 2, 4):uint()

        -- Reconstruct full 32-bit epoch seconds from the 16-bit value
        local packet_seconds = math.floor(pinfo.abs_ts)
        local epoch_seconds = (math.floor(packet_seconds / 65536) * 65536) + seconds_raw

        local iso_str = format_iso8601(epoch_seconds, nanoseconds)

        -- Build protocol tree anchored to the 6 source MAC bytes
        local subtree = tree:add(mac_ts, buf(offset, 6), "Arista MAC Timestamp")
        subtree:add(f_seconds, buf(offset, 2))
        subtree:add(f_nanoseconds, buf(offset + 2, 4))
        local time = NSTime(epoch_seconds, nanoseconds)
        subtree:add(f_timestamp, buf(offset, 6), time)
        subtree:add(f_iso8601, buf(offset, 6), iso_str)

        -- Append to info column (don't overwrite -- we're a post-dissector)
        pinfo.cols.info:append(" [Arista MAC TS: " .. iso_str .. "]")
    end
end
