-- DHT-RPC v3 Wireshark prototype
-- Source basis: holepunchto/dht-rpc lib/io.js (v6.x)
-- This prototype validates the wire layout; the bounty deliverable should be a
-- production C dissector with UDX handoff, HyperDHT decoding, fixtures and fuzzing.

local dhtrpc = Proto("dhtrpc", "DHT-RPC")

local command_names = {
  [0] = "PING",
  [1] = "PING_NAT",
  [2] = "FIND_NODE",
  [3] = "DOWN_HINT",
  [4] = "DELAYED_PING"
}

local f_header = ProtoField.uint8("dhtrpc.header", "Header", base.HEX)
local f_version = ProtoField.uint8("dhtrpc.version", "Protocol version", base.DEC, nil, 0x0f)
local f_direction = ProtoField.uint8("dhtrpc.direction", "Direction", base.DEC, { [0] = "Request", [1] = "Response" }, 0x10)
local f_flags = ProtoField.uint32("dhtrpc.flags", "Flags", base.HEX)
local f_has_id = ProtoField.bool("dhtrpc.flags.id", "Has node ID")
local f_has_token = ProtoField.bool("dhtrpc.flags.token", "Has token")
local f_internal = ProtoField.bool("dhtrpc.flags.internal", "Internal command")
local f_has_target = ProtoField.bool("dhtrpc.flags.target", "Has target")
local f_has_value = ProtoField.bool("dhtrpc.flags.value", "Has value")
local f_has_closer = ProtoField.bool("dhtrpc.flags.closer_nodes", "Has closer nodes")
local f_has_error = ProtoField.bool("dhtrpc.flags.error", "Has error")
local f_tid = ProtoField.uint16("dhtrpc.tid", "Transaction ID", base.HEX)
local f_to_ip = ProtoField.ipv4("dhtrpc.to.ip", "Destination IPv4")
local f_to_port = ProtoField.uint16("dhtrpc.to.port", "Destination port", base.DEC)
local f_id = ProtoField.bytes("dhtrpc.id", "Node ID")
local f_token = ProtoField.bytes("dhtrpc.token", "Token")
local f_command = ProtoField.uint32("dhtrpc.command", "Command", base.DEC, command_names)
local f_target = ProtoField.bytes("dhtrpc.target", "Target")
local f_closer_count = ProtoField.uint32("dhtrpc.closer_nodes.count", "Closer-node count", base.DEC)
local f_closer_ip = ProtoField.ipv4("dhtrpc.closer_nodes.ip", "Closer-node IPv4")
local f_closer_port = ProtoField.uint16("dhtrpc.closer_nodes.port", "Closer-node port", base.DEC)
local f_error = ProtoField.uint32("dhtrpc.error", "Error code", base.DEC)
local f_value_length = ProtoField.uint32("dhtrpc.value.length", "Value length", base.DEC)
local f_value = ProtoField.bytes("dhtrpc.value", "Value")

dhtrpc.fields = {
  f_header, f_version, f_direction, f_flags,
  f_has_id, f_has_token, f_internal, f_has_target, f_has_value,
  f_has_closer, f_has_error, f_tid, f_to_ip, f_to_port,
  f_id, f_token, f_command, f_target, f_closer_count,
  f_closer_ip, f_closer_port, f_error, f_value_length, f_value
}

local e_truncated = ProtoExpert.new(
  "dhtrpc.expert.truncated",
  "Truncated DHT-RPC field",
  expert.group.MALFORMED,
  expert.severity.ERROR
)
local e_malformed = ProtoExpert.new(
  "dhtrpc.expert.malformed",
  "Malformed DHT-RPC payload",
  expert.group.MALFORMED,
  expert.severity.ERROR
)
local e_unknown_version = ProtoExpert.new(
  "dhtrpc.expert.unknown_version",
  "Unsupported DHT-RPC version",
  expert.group.PROTOCOL,
  expert.severity.WARN
)

dhtrpc.experts = { e_truncated, e_malformed, e_unknown_version }

local function remaining(tvb, offset)
  return tvb:len() - offset
end

local function require_bytes(tvb, offset, count, tree, label)
  if remaining(tvb, offset) >= count then return true end
  tree:add_proto_expert_info(e_truncated, label .. " needs " .. count .. " bytes")
  return false
end

local function read_compact_uint(tvb, offset, tree, field, label)
  if not require_bytes(tvb, offset, 1, tree, label) then return nil, offset end
  local prefix = tvb(offset, 1):uint()
  local size = 1
  local value = prefix

  if prefix == 0xfd then size = 3
  elseif prefix == 0xfe then size = 5
  elseif prefix == 0xff then size = 9
  end

  if not require_bytes(tvb, offset, size, tree, label) then return nil, offset end

  if size == 3 then value = tvb(offset + 1, 2):le_uint()
  elseif size == 5 then value = tvb(offset + 1, 4):le_uint()
  elseif size == 9 then
    local wide = tvb(offset + 1, 8):le_uint64()
    value = tonumber(tostring(wide))
    if value == nil then
      tree:add_proto_expert_info(e_malformed, label .. " is too large for the prototype")
      return nil, offset
    end
  end

  if field ~= nil then tree:add(field, value) end
  return value, offset + size
end

local function add_address(tvb, offset, tree, ip_field, port_field, label)
  if not require_bytes(tvb, offset, 6, tree, label) then return nil end
  tree:add(ip_field, tvb(offset, 4))
  tree:add_le(port_field, tvb(offset + 4, 2))
  return offset + 6
end

local function add_fixed(tvb, offset, count, tree, field, label)
  if not require_bytes(tvb, offset, count, tree, label) then return nil end
  tree:add(field, tvb(offset, count))
  return offset + count
end

local function add_value(tvb, offset, tree)
  local length
  length, offset = read_compact_uint(tvb, offset, tree, f_value_length, "value length")
  if length == nil then return nil end
  if length > remaining(tvb, offset) then
    tree:add_proto_expert_info(e_truncated, "value length exceeds the remaining payload")
    return nil
  end
  tree:add(f_value, tvb(offset, length))
  return offset + length
end

local function dissect_payload(tvb, pinfo, root)
  if tvb:len() < 10 then return false end

  local header = tvb(0, 1):uint()
  local is_request = header == 0x03
  local is_response = header == 0x13
  if not is_request and not is_response then return false end

  pinfo.cols.protocol = "DHT-RPC"
  local tree = root:add(dhtrpc, tvb(), "DHT-RPC v3 " .. (is_request and "Request" or "Response"))
  tree:add(f_header, tvb(0, 1))
  tree:add(f_version, tvb(0, 1))
  tree:add(f_direction, tvb(0, 1))

  if bit32.band(header, 0x0f) ~= 3 then
    tree:add_proto_expert_info(e_unknown_version)
  end

  local offset = 1
  local flags
  flags, offset = read_compact_uint(tvb, offset, tree, f_flags, "flags")
  if flags == nil then return true end

  if not require_bytes(tvb, offset, 8, tree, "fixed request/response header") then return true end
  tree:add_le(f_tid, tvb(offset, 2))
  pinfo.cols.info = (is_request and "Request" or "Response") .. " tid=0x" .. string.format("%04x", tvb(offset, 2):le_uint())
  offset = offset + 2
  offset = add_address(tvb, offset, tree, f_to_ip, f_to_port, "destination endpoint")
  if offset == nil then return true end

  local has_id = bit32.band(flags, 1) ~= 0
  local has_token = bit32.band(flags, 2) ~= 0
  tree:add(f_has_id, has_id)
  tree:add(f_has_token, has_token)

  if has_id then
    offset = add_fixed(tvb, offset, 32, tree, f_id, "node ID")
    if offset == nil then return true end
  end
  if has_token then
    offset = add_fixed(tvb, offset, 32, tree, f_token, "token")
    if offset == nil then return true end
  end

  if is_request then
    local internal = bit32.band(flags, 4) ~= 0
    local has_target = bit32.band(flags, 8) ~= 0
    local has_value = bit32.band(flags, 16) ~= 0
    tree:add(f_internal, internal)
    tree:add(f_has_target, has_target)
    tree:add(f_has_value, has_value)

    local command
    command, offset = read_compact_uint(tvb, offset, tree, f_command, "command")
    if command == nil then return true end
    pinfo.cols.info:append(" command=" .. (command_names[command] or tostring(command)))

    if has_target then
      offset = add_fixed(tvb, offset, 32, tree, f_target, "target")
      if offset == nil then return true end
    end
    if has_value then
      offset = add_value(tvb, offset, tree)
      if offset == nil then return true end
    end
  else
    local has_closer = bit32.band(flags, 4) ~= 0
    local has_error = bit32.band(flags, 8) ~= 0
    local has_value = bit32.band(flags, 16) ~= 0
    tree:add(f_has_closer, has_closer)
    tree:add(f_has_error, has_error)
    tree:add(f_has_value, has_value)

    if has_closer then
      local count
      count, offset = read_compact_uint(tvb, offset, tree, f_closer_count, "closer-node count")
      if count == nil then return true end
      if count > math.floor(remaining(tvb, offset) / 6) then
        tree:add_proto_expert_info(e_truncated, "closer-node count exceeds the remaining payload")
        return true
      end
      for _ = 1, count do
        offset = add_address(tvb, offset, tree, f_closer_ip, f_closer_port, "closer node")
        if offset == nil then return true end
      end
    end

    if has_error then
      local error_code
      error_code, offset = read_compact_uint(tvb, offset, tree, f_error, "error code")
      if error_code == nil then return true end
      pinfo.cols.info:append(" error=" .. tostring(error_code))
    end
    if has_value then
      offset = add_value(tvb, offset, tree)
      if offset == nil then return true end
    end
  end

  if offset < tvb:len() then
    tree:add_proto_expert_info(e_malformed, tostring(tvb:len() - offset) .. " trailing bytes")
  end
  return true
end

function dhtrpc.dissector(tvb, pinfo, tree)
  if dissect_payload(tvb, pinfo, tree) then return tvb:len() end
  return 0
end

dhtrpc:register_heuristic("udp", function(tvb, pinfo, tree)
  return dissect_payload(tvb, pinfo, tree)
end)

DissectorTable.get("udp.port"):add_for_decode_as(dhtrpc)

