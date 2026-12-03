-- dxpc.lua - DXCluster PC Packet Cluster Protocol
-- Ref URL: https://wiki.dxcluster.org/wiki/DXSpider_PC_Packet_Cluster_Protocol

local protoname_short = "dxpc"
local protoname_long  = "DXCluster PC Packet Cluster"
local dxpc = Proto( protoname_short, protoname_long)

-----------------------------------------------------------------------------
-- Dictionnaries
-----------------------------------------------------------------------------
local p_dxpc_topic_name = {
	[0x3130] = "Talk mode",
	[0x3131] = "DX info",
	[0x3132] = "Announcement",
	[0x3133] = "Stn into CONF",
	[0x3134] = "Stn out of CONF",
	[0x3135] = "Conference Mode",
	[0x3136] = "PC user add",
	[0x3137] = "PC user delete",
	[0x3138] = "PC initialization: RequestInit",
	[0x3139] = "PC initialization: NodeAdd",
	[0x3230] = "PC initialization: InitDone",
	[0x3231] = "PC initialization: NodeDelete",
	[0x3232] = "PC initialization: PCDone",
	[0x3233] = "WWV info",
	[0x3234] = "Here status info",
	[0x3235] = "DX/WWV merge req",
	[0x3236] = "Merge DX info",
	[0x3237] = "Merge WWV info",
	[0x3238] = "PC Mail: SendSubject",
	[0x3239] = "PC Mail: SendText",
	[0x3330] = "PC Mail: AckSubject",
	[0x3331] = "PC Mail: AckText",
	[0x3332] = "PC Mail: CompleteText",
	[0x3333] = "PC Mail: AckCompleteText",
	[0x3334] = "Remote commands: Command",
	[0x3335] = "Remote commands: Response",
	[0x3336] = "Remote commands: Show Command",
	[0x3337] = "Remote commands: Needs db update",
	[0x3338] = "PC initialization: Connected nodes",
	[0x3339] = "NodeDelete w/Discon",
	[0x3430] = "PC file forward",
	[0x3431] = "User info",
	[0x3432] = "Forwarding abort",
	[0x3434] = "Remote DB request",
	[0x3435] = "Remote DB response",
	[0x3436] = "Remote DB complete",
	[0x3437] = "Remote DB update",
	[0x3438] = "Remote userDB req",
	[0x3439] = "Bulletin delete",
	[0x3530] = "Local User count",
	[0x3531] = "Ping",
	[0x3631] = "DX Info",
	[0x3733] = "WCY Info",
	[0x3735] = "Unknown",
	[0x3834] = "CLX Remote CMD Send",
	[0x3835] = "CLX Remote CMD Reply",
	[0x3932] = "Routing", 
	[0x3933] = "Report",
}

local routing_type_desc = {
	[0x41] = "Add nodes or users",
	[0x43] = "Current configuration",
	[0x44] = "Delete nodes or users",
	[0x4B] = "Keepalive",
}

local is_here_desc = { [0] = "Not here", [1] = "Is here", }
local is_pc_desc   = { [0] = "Not a PC", [1] = "Is a PC", }
local is_node_desc = { [0] = "Not a node", [1] = "Is a node", }
-----------------------------------------------------------------------------
-- Protocol Fields
-----------------------------------------------------------------------------
local pf = {
	magic               = ProtoField.uint16( protoname_short .. ".magic"               , "Magic"                , base.HEX),
	topic               = ProtoField.uint16( protoname_short .. ".topic"               , "Topic"                , base.HEX, p_dxpc_topic_name),
																				     
	sft                 = ProtoField.string( protoname_short .. ".soft"                , "Software"             , base.ASCII),
	sft_info            = ProtoField.string( protoname_short .. ".soft.info"           , "Software info"        , base.ASCII),
	sft_ver             = ProtoField.string( protoname_short .. ".soft.topic"          , "Software version"     , base.ASCII),
																				     
	routing             = ProtoField.string( protoname_short .. ".routing"	           , "Routing"              , base.ASCII),
	routing_orig        = ProtoField.string( protoname_short .. ".routing.origin"      , "Originating Node"     , base.ASCII),
	routing_ts          = ProtoField.string( protoname_short .. ".routing.ts"          , "Seconds from midnight", base.ASCII),
	routing_type        = ProtoField.uint8 ( protoname_short .. ".routing.type"        , "Record type"          , base.HEX, routing_type_desc),
	routing_remote      = ProtoField.uint8 ( protoname_short .. ".routing.remote"      , "Remote flags"         , base.DEC),
	routing_is_here     = ProtoField.uint8 ( protoname_short .. ".routing.remote.here" , "Here"                 , base.DEC, is_here_desc, 0x01),
	routing_is_pc       = ProtoField.uint8 ( protoname_short .. ".routing.remote.pc"   , "PC"                   , base.DEC, is_pc_desc  , 0x02),
	routing_is_node     = ProtoField.uint8 ( protoname_short .. ".routing.remote.node" , "Node"                 , base.DEC, is_node_desc, 0x04),
	routing_qrz         = ProtoField.string( protoname_short .. ".routing.remote.qrz"  , "Remote callsign"      , base.ASCII),
	routing_addr        = ProtoField.string( protoname_short .. ".routing.remote.addr" , "Remote address"       , base.ASCII),
	
	ping_dst            = ProtoField.string( protoname_short .. ".ping.dst"	           , "Destination Callsign" , base.ASCII),
	ping_src            = ProtoField.string( protoname_short .. ".ping.src"	           , "Source Callsign"      , base.ASCII),
	ping_hops           = ProtoField.string( protoname_short .. ".ping.hops"           , "Hops Count"           , base.ASCII),

	dx_qrg              = ProtoField.string( protoname_short .. ".dx.qrg"              , "Frequency (kHz)"      , base.ASCII),
	dx_qrz              = ProtoField.string( protoname_short .. ".dx.qrz"              , "DX Callsign"          , base.ASCII),
	dx_date             = ProtoField.string( protoname_short .. ".dx.date"             , "DX Date"              , base.ASCII),
	dx_time             = ProtoField.string( protoname_short .. ".dx.time"             , "DX Time"              , base.ASCII),
	dx_comment          = ProtoField.string( protoname_short .. ".dx.comment"          , "Comment"              , base.ASCII),
	dx_reporter         = ProtoField.string( protoname_short .. ".dx.reporter"         , "Reporter's Callsign"  , base.ASCII),
	dx_origin           = ProtoField.string( protoname_short .. ".dx.origin"           , "Origin Node"          , base.ASCII),
}
dxpc.fields = pf

local pf_table = {
	[0x3131] = { [1] = false, [2] = pf.sft_ver, [3] = pf.sft_ver, [4] = pf.sft_ver, [5] = pf.sft_ver, [6] = pf.sft_ver, [7] = pf.sft_ver, [8] = pf.sft_ver },
	[0x3138] = { [1] = pf.sft_info     , [2] = pf.sft_ver },
	[0x3531] = { [1] = false           , [2] = false        , [3] = false },
	[0x3932] = { [1] = pf.routing_orig , [2] = pf.routing_ts, [3] = pf.routing_type, [4] = false, [5] = false, [6] = false },
}

local ef = {
	claimed    = ProtoExpert.new( "dxpc.heur.claimed", "Conversation claimed by dxpc heuristic", expert.group.PROTOCOL, expert.severity.CHAT),
	unexpected = ProtoExpert.new( "dxpc.unexpected"  , "Unexpected field"                      , expert.group.PROTOCOL, expert.severity.WARN),
	malformed  = ProtoExpert.new( "dxpc.malformed"   , "Malformed field"                       , expert.group.PROTOCOL, expert.severity.WARN),
}
dxpc.experts = ef

-----------------------------------------------------------------------------
-- Dissector settings
-----------------------------------------------------------------------------
dxpc.prefs.negative_cache 	= Pref.bool("Skip non-matching streams", true, "After 'Max probe packets' payload segments without a match, stop running the heuristic on that TCP stream")
dxpc.prefs.max_probe 		= Pref.uint("Max probe packets", 5, "Number of payload segments to test before giving up on a stream")

-----------------------------------------------------------------------------
-- AX.25 / TCP stream tracking
-----------------------------------------------------------------------------
-- Returns the field extractor, or nil if the field doesn't exist in this build.
local function try_field(name)
    local ok, f = pcall(Field.new, name)
    return ok and f or nil
end
-- streams[key] = { state = "probing"|"ours"|"not_ours",
--                  probes = n, last_frame = n, claimed_frame = n }

local f_ax25_stream = try_field("ax25.stream")
local f_tcp_stream = Field.new("tcp.stream")

local streams = {}

function dxpc.init()
    streams = {}
end

local function stream_key(pinfo)
    -- With tunnels (TCP in TCP), several tcp.stream values can exist. Take
    -- the innermost one (the last value).
	if f_ax25_stream then
		local all = { f_ax25_stream() }
		local fi = all[#all]
		if fi then return "ax25:" .. tostring(fi.value) end
	end
	
	local all = { f_tcp_stream() }
	local fi = all[#all]
	if fi then return "tcp:" .. tostring(fi.value) end

    -- Fallback: direction-independent 4-tuple.
    local a = tostring(pinfo.src) .. ":" .. tostring(pinfo.src_port)
    local b = tostring(pinfo.dst) .. ":" .. tostring(pinfo.dst_port)
    if a > b then a, b = b, a end
    return a .. "<->" .. b
end

-----------------------------------------------------------------------------
-- Utility functions
-----------------------------------------------------------------------------
-- Heuristic trigger
local function looks_like_dxpc(tvb)
    if tvb:len() < 5 						then return false end
    if tvb(0, 2):uint() ~= 0x5043			then return false end	-- PC
	if tvb(4, 1):uint() ~= 0x5E				then return false end	-- ^
    local topic = tvb(2, 2):uint()
	-- Check valid cases
	if ( p_dxpc_topic_name[ topic ] ~= nil ) then return true end
    return false
end

-- Tokenizer (skip header)
local function tokenize_dxpc_sentence( tvb)
	local tokens = {}
	local str = tvb:raw()
	local first = true;
	for pos, tok in str:gmatch( "()([^%^\r\n]*)%^") do
		if first then 
			first = false
		else
			tokens[#tokens + 1] = tvb:range(pos - 1, #tok)
		end
	end
	return tokens
end

-----------------------------------------------------------------------------
-- Dissector functions
-----------------------------------------------------------------------------
local function dissect_hop_count( token, subtree)
	local hopcount = nil
	if ( token:len() == 3 and token(0,1):uint() == 0x48 ) then
		hopcount = token(1):string()
	end
	
	if ( hopcount ~= nil ) then
		subtree:add( token, "Hops remaining: " .. hopcount)
	else
		local hr = subtree:add( token, "Hops remaining: [malformed]")
		hr:add_proto_expert_info( ef.unexpected)
	end
	
end

local function dissect_legacy_dx( rec_type, k, token, pinfo, subtree)
	if     ( k == 1 ) then subtree:add( pf.dx_qrg, token)
	elseif ( k == 2 ) then subtree:add( pf.dx_qrz, token)
	elseif ( k == 3 ) then subtree:add( pf.dx_date, token)
	elseif ( k == 4 ) then subtree:add( pf.dx_time, token)
	elseif ( k == 5 ) then subtree:add( pf.dx_comment, token)
	elseif ( k == 6 ) then subtree:add( pf.dx_reporter, token)
	elseif ( k == 7 ) then subtree:add( pf.dx_origin, token)
	--elseif ( k == 8 ) then subtree:add( pf., token)
	end
end

local function dissect_ping_attr( rec_type, k, token, pinfo, subtree)
	if     ( k == 1 ) then subtree:add( pf.ping_dst, token)
	elseif ( k == 2 ) then subtree:add( pf.ping_src, token)
	elseif ( k == 3 ) then subtree:add( pf.ping_hops, token)
	end
end

local function dissect_routing_attr( rec_type, k, token, pinfo, subtree)
	local nexthop_fieldloc = { [0x41] = 4, [0x43] = nil, [0x44] = nil, [0x4B] = nil }
	local    dest_fieldloc = { [0x41] = 5, [0x43] =   5, [0x44] =   5, [0x4B] = nil }
	
	if ( nexthop_fieldloc[rec_type] ~= nil and k == nexthop_fieldloc[rec_type] ) then
		local nh_tree = subtree:add( token, "Next Hop")
	end
	
	if ( dest_fieldloc[rec_type] ~= nil and k == dest_fieldloc[rec_type] ) then
		local colon = token:string():find( ":", 1, true)
		if not colon then return end
	
		local dest_tree = subtree:add( token, "Destination")
		local flags = dest_tree:add( token(0,1), "Remote flags")
		flags:add( pf.routing_is_here, token(0,1))
		flags:add( pf.routing_is_pc  , token(0,1))
		flags:add( pf.routing_is_node, token(0,1))
		dest_tree:add( pf.routing_qrz, token(1, colon-2))
		dest_tree:add( pf.routing_addr, token(colon), (token(colon):string():gsub( ',', ':')))
	end
end

local dissect_attr_func = {
	[0x3531] = dissect_ping_attr,
	[0x3932] = dissect_routing_attr,
}

-- PDU dissector
local function dissect_pdu(tvb, pinfo, tree)
	local topic = tvb(2, 2):uint()
	local routing_type = nil
	
    local subtree = tree:add( dxpc, tvb(), protoname_long)
	subtree:add( pf.magic, tvb( 0, 2))
	subtree:add( pf.topic, tvb( 2, 2))
	
	if( pf_table[topic] ~= nil ) then
		for k, token in pairs( tokenize_dxpc_sentence( tvb) ) do
			if(      pf_table[topic][k] == nil   ) then
				-- Unexpected field
				subtree:add_proto_expert_info( ef.unexpected)
	
			elseif( pf_table[topic][k] == false ) then
				-- Special field
				if ( token:len() ~= 0 and dissect_attr_func[topic] ~= nil ) then 
					dissect_attr_func[topic]( routing_type, k, token, pinfo, subtree)
				end
				
			else
				subtree:add( pf_table[topic][k], token)
				if ( pf_table[topic][k] == pf.routing_type ) then routing_type = token:uint(); end
				
			end
		end
	end
	
	pinfo.cols.info = p_dxpc_topic_name[ topic ];
	local st = streams[stream_key(pinfo)]
    if st and st.claimed_frame == pinfo.number then
        subtree:add_proto_expert_info( ef.claimed )
    end
end

-- Main dissector
function dxpc.dissector(tvb, pinfo, tree)
    if tvb:len() < 5 then return 0 end
	
	local st = streams[stream_key(pinfo)]
	if st and st.claimed_frame and pinfo.number < st.claimed_frame then
		return 0
	end
	
    pinfo.cols.protocol = dxpc.name:upper()
    pinfo.cols.info:clear()
    dissect_pdu( tvb, pinfo, tree)
	
    return tvb:len()
end

-----------------------------------------------------------------------------
-- Heuristic dissector
-----------------------------------------------------------------------------
local function heur_dissect(tvb, pinfo, tree)
    if tvb:len() == 0 then return false end

    local key = stream_key(pinfo)
    local st  = streams[key]

    if st == nil then
        st = { state = "probing", probes = 0 }
        streams[key] = st
		
    elseif st.state == "not_ours" then
        return false                  -- skipped: already rejected
		
    elseif st.state == "ours" then
        -- Normally unreachable, since the conversation dissector runs first.
        -- Can happen if it returned 0 (e.g. decode_before_match = false).
        if st.claimed_frame and pinfo.number < st.claimed_frame then
            return false
        end
        return dxpc.dissector(tvb, pinfo, tree) > 0
    end

    if not looks_like_dxpc(tvb) then
        -- Count each frame only once (re-dissection in the GUI calls us again).
        if dxpc.prefs.negative_cache and not pinfo.visited and st.last_frame ~= pinfo.number then
            st.last_frame = pinfo.number
            st.probes = st.probes + 1
            if st.probes >= dxpc.prefs.max_probe then
                st.state = "not_ours"
            end
        end
        return false
    end

    -- Match: claim the whole TCP conversation.
    st.state = "ours"
    st.claimed_frame = pinfo.number
    pinfo.conversation = dxpc

    dxpc.dissector(tvb, pinfo, tree)
    return true
end

-----------------------------------------------------------------------------
-- Heuristic dissector registration
-----------------------------------------------------------------------------
if ( f_ax25_stream ~= nil ) then
	dxpc:register_heuristic("ax25_nol3", heur_dissect)
end
dxpc:register_heuristic("tcp", heur_dissect)
