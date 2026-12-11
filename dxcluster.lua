-- dxcluster.lua - DX Cluster prototype dissector 
-- Requires Wireshark >= 5.1 for Heuristic decoding in ax25_nol3

local protoname_short = "dxcluster"
local protoname_long  = "DX Cluster prototype dissector"
local dx = Proto( protoname_short, protoname_long)

-- Minimal "realistic" frame, length 27:
-- DX de A: 0.0 A 1337Z
local DX_MIN_MSG_SZ = 20

-----------------------------------------------------------------------------
-- Protocol Definition
-----------------------------------------------------------------------------
local bool_map = { [0] = "No", [1] = "Yes" }
local gmf_map = {
	["qui"] = "Quiet",
	["act"] = "Active",
	["min"] = "Minor storm",
	["maj"] = "Major storm",
	["sev"] = "Severe storm",
	["mag"] = "Magnetic storm",
	["war"] = "Warning",
	["nil"] = "No information available",
}

local sa_map = {
	["qui"] = "Quiet",
	["eru"] = "Eruptive",
	["act"] = "Active",
	["maj"] = "Major flares expected",
	["pro"] = "Proton flares expected",
	["war"] = "Warning condition",
	["nil"] = "Warning ended",
}
-----------------------------------------------------------------------------
-- Protocol Fields
-----------------------------------------------------------------------------
local pf = {
	reporter = ProtoField.string( protoname_short .. ".reporter"  , "Reporter"                , base.ASCII),
	reported = ProtoField.string( protoname_short .. ".reported"  , "Reported"                , base.ASCII),
	freq     = ProtoField.string( protoname_short .. ".freq"      , "Frequency"               , base.ASCII),
	comment  = ProtoField.string( protoname_short .. ".comment"   , "Comment"                 , base.ASCII),
	time     = ProtoField.string( protoname_short .. ".time"      , "Time of day"             , base.ASCII),
	locator  = ProtoField.string( protoname_short .. ".locator"   , "Locator"                 , base.ASCII),

	a        = ProtoField.uint8 ( protoname_short .. ".a"         , "A-index"                 , base.ASCII),
	k        = ProtoField.uint8 ( protoname_short .. ".k"         , "K-index"                 , base.ASCII),
	exp_k    = ProtoField.uint8 ( protoname_short .. ".k.expected", "Expected K-index"        , base.ASCII),
	r        = ProtoField.uint8 ( protoname_short .. ".r"         , "Sunspot Number"          , base.ASCII),
	aurora   = ProtoField.string( protoname_short .. ".aurora"    , "Active Aurora"           , base.ASCII),
	gmf      = ProtoField.string( protoname_short .. ".gmf"       , "Geomagnetic Flux Status" , base.ASCII),
	sa       = ProtoField.string( protoname_short .. ".sa"        , "Solar Activity"          , base.ASCII),
	sfi      = ProtoField.string( protoname_short .. ".sfi"       , "Solar Flux Index"        , base.ASCII),
}
dx.fields = pf

local wcy_attr_map = {
	["A"] = pf.a,
	["expK"] = pf.exp_k,
	["K"] = pf.k,
	["R"] = pf.r,
	["Au"] = pf.aurora,
	["GMF"] = pf.gmf,
	["SA"] = pf.sa,
	["SFI"] = pf.sfi
}

local wcy_bcd_map = {
	["A"] = true,
	["expK"] = true,
	["K"] = true,
	["R"] = true,
	["SFI"] = true
}


local ef = {
	deducted   = ProtoExpert.new( protoname_short ..".expert.deducted"    , "Deducted field"       , expert.group.ASSUMPTION , expert.severity.NOTE),
	unicast    = ProtoExpert.new( protoname_short ..".expert.unicast"     , "Unicast frame"        , expert.group.PROTOCOL   , expert.severity.NOTE),
	malformed  = ProtoExpert.new( protoname_short ..".expert.malformed"   , "Malformed field"      , expert.group.MALFORMED  , expert.severity.ERROR),
	undecoded  = ProtoExpert.new( protoname_short ..".expert.undocumented", "Undocumented field"   , expert.group.UNDECODED  , expert.severity.WARN),
}
dx.experts = ef

-----------------------------------------------------------------------------
-- AX.25 fields
-----------------------------------------------------------------------------
local f_ax25_ctl = Field.new("ax25.ctl")
--local f_ax25_dst = Field.new("ax25.dst")
local f_ax25_src = Field.new("ax25.src")
local f_ax25_pid = Field.new("ax25.pid")

-----------------------------------------------------------------------------
-- Utility functions
-----------------------------------------------------------------------------
local function tokenize_dx_mesg( tvb, regex)
	local tokens = {}
	local str = tvb:raw()
	for pos, tok in str:gmatch( regex) do
		tokens[#tokens + 1] = tvb:range(pos - 1, #tok)
	end
	return tokens
end

local function split_tlv( tvb)
	if not tvb or tvb:len() < 3 then return nil, nil end
	local separator = tvb():string():find('=')
	if not separator or separator > tvb:len()-1 then return nil, nil end
	return tvb( 0, separator-1), tvb( separator)
end

-- Strip the End of line characters
local function strip_eol( tvb)
	local eol_chars = { [0x07] = true, [0x0a] = true, [0x0d] = true }

	local result = tvb
	local len = result:len()
	while len ~= 0 do
		len = result:len()
		local val = result( len-1, 1):uint()
		if eol_chars[val] == nil then break end
		result = result( 0, len-1):tvb()
	end
	return result
end

-- Strip leading whitespaces
local function strip_lws( tvb)
	if not tvb then return nil end
	local first_char = tvb():string():find('%S')
	if not first_char then return nil end
	return tvb( first_char-1)
end

-- Strip trailing whitespaces
local function strip_tws( tvb)
	if not tvb then return nil end
	local last_char = tvb():string():find('%s+$')
	if not last_char or last_char > tvb:len() then return tvb() end
	return tvb( 0, last_char-1)
end

local function add_mapped_entry( subtree, tok, rhs, protofield, map)
	if map[rhs:string()] ~= nil then
		subtree:add( protofield, tok, map[rhs:string()])
	else
		-- FIXME: subtree_add_proto_expert_info( ef.undecoded, tok)
	end
end

-----------------------------------------------------------------------------
-- DXCluster Packets
-----------------------------------------------------------------------------
local function looks_like_dxcluster( tvb)
	local len = tvb:len()

	if tvb( 0, 6):string() ~= "DX de " then return false end
	return true
end

local function dissect_dxcluster( tvb, pinfo, tree)
	local line_tvb = strip_eol( tvb(6)) -- 'DX de '

	-- Reporting callsign
	local reporter_delim = line_tvb():string():find("[:>]")
	if not reporter_delim then return false end
	local reporter = line_tvb( 0, reporter_delim-1)
	
	line_tvb = strip_lws( line_tvb( reporter_delim):tvb())

	-- Reported Frequency
	local qrg_end = line_tvb():string():find("%s")
	if not qrg_end then return false end
	local qrg = line_tvb( 0, qrg_end-1)

	line_tvb = strip_lws( line_tvb( qrg_end):tvb())
	
	-- Reported DX
	local reported_end = line_tvb():string():find("%s")
	if not reported_end then return false end
	local reported = line_tvb( 0, reported_end-1)

	line_tvb = strip_lws( line_tvb( reported_end):tvb())
	
	-- Check presence of locator
	-- TODO
	
	-- Extract time
	local time = nil
	if line_tvb( line_tvb:len()-1):string() == "Z" then
		time = line_tvb( line_tvb:len()-5)
		line_tvb = line_tvb( 0, line_tvb:len()-5):tvb()
	end
	
	-- Process optional comment
	local comment = nil
	if line_tvb then
		comment = strip_lws( line_tvb)
		if comment then 
			comment = strip_tws( comment:tvb())
		end
	end

	-- Build the dissection tree
	local subtree = tree:add( dx, tvb)
	subtree:add( pf.reporter, reporter)
	subtree:add( pf.freq    , qrg)
	subtree:add( pf.reported, reported)
	if comment then subtree:add( pf.comment, comment) end
	if time then subtree:add( pf.time, time) end
	if locator then subtree:add( pf.locator, locator) end

	-- Update info
	pinfo.cols.info = "Report from " .. reporter:string() .. ": " .. reported:string() .. " on " .. qrg:string() .. " kHz"
	return true
end

-----------------------------------------------------------------------------
-- Sunspot Packets
-----------------------------------------------------------------------------
local function looks_like_wcy( tvb)
	local len = tvb:len()

	if tvb( 0, 7):string() ~= "WCY de " then return false end
	return true
end

local function looks_like_wwv( tvb)
	local len = tvb:len()

	if tvb( 0, 7):string() ~= "WWV de " then return false end
	return true
end

local function dissect_wcy( tvb, pinfo, tree)
	local line_tvb = strip_eol( tvb(6)) -- 'WCY de '

	-- Reporting callsign
	local reporter_delim = line_tvb():string():find(" <")
	if not reporter_delim then return false end
	local reporter = strip_lws( line_tvb( 0, reporter_delim-1))

	line_tvb = strip_lws( line_tvb( reporter_delim+1):tvb())

	-- Report time
	local time_delim = line_tvb():string():find(">")
	if not time_delim then return false end
	local time = line_tvb( 0, time_delim-1)

	-- Skip to beginning of payload
	local payload_delim = line_tvb():string():find(":")
	if not payload_delim then return false end
	local line_tvb = strip_lws( line_tvb( payload_delim+1):tvb())

	-- Build the dissection tree
	local subtree = tree:add( dx, tvb)
	subtree:add( pf.reporter, reporter)
	subtree:add( pf.time, time)

	for _, tok in pairs( tokenize_dx_mesg( line_tvb, "()([^ ]*)")) do
		local lhs, rhs = split_tlv( tok)
		if lhs ~= nil and rhs ~= nil and wcy_attr_map[lhs:string()] ~= nil then
			if wcy_bcd_map[lhs:string()] then
				subtree:add( wcy_attr_map[lhs:string()], tok, tonumber(rhs:string()))

			elseif lhs:string() == "GMF" then
				add_mapped_entry( subtree, tok, rhs, pf.gmf, gmf_map)

			elseif lhs:string() == "SA" then
				add_mapped_entry( subtree, tok, rhs, pf.sa, sa_map)

			else
				subtree:add( wcy_attr_map[lhs:string()], tok, rhs:string())
			end
		-- TODO: else expert info undecoded
		end
	end
	pinfo.cols.info = "Sunsport report (WCY)"
end

local function dissect_wwv( tvb, pinfo, tree)
	local line_tvb = strip_eol( tvb(6)) -- 'WWV de '

	-- Reporting callsign
	local reporter_delim = line_tvb():string():find(" <")
	if not reporter_delim then return false end
	local reporter = strip_lws( line_tvb( 0, reporter_delim-1))

	line_tvb = strip_lws( line_tvb( reporter_delim+1):tvb())

	-- Report time
	local time_delim = line_tvb():string():find(">")
	if not time_delim then return false end
	local time = line_tvb( 0, time_delim-1)

	-- Skip to beginning of payload
	local payload_delim = line_tvb():string():find(":")
	if not payload_delim then return false end
	local line_tvb = strip_lws( line_tvb( payload_delim+1):tvb())

	-- Build the dissection tree
	local subtree = tree:add( dx, tvb)
	subtree:add( pf.reporter, reporter)
	subtree:add( pf.time, time)
	for _, tok in pairs( tokenize_dx_mesg( line_tvb, "()([^ ,]*)")) do
		local lhs, rhs = split_tlv( tok)
		if lhs ~= nil and rhs ~= nil and wcy_attr_map[lhs:string()] ~= nil then
			if wcy_bcd_map[lhs:string()] then
				subtree:add( wcy_attr_map[lhs:string()], tok, tonumber(rhs:string()))
			else
				subtree:add( wcy_attr_map[lhs:string()], tok, rhs:string())
			end
		end
	end
	pinfo.cols.info = "Sunsport report (WWV)"
end

-- Main dissector
function dx.dissector(tvb, pinfo, tree)
	if tvb:len() < DX_MIN_MSG_SZ then return false end
	
	if looks_like_dxcluster( tvb) then 
		if not dissect_dxcluster( tvb, pinfo, tree) then
			local subtree = tree:add( dx, tree)
			subtree:add_proto_expert_info( ef.malformed)
		end

	elseif looks_like_wcy( tvb) then dissect_wcy( tvb, pinfo, tree)
	elseif looks_like_wwv( tvb) then dissect_wwv( tvb, pinfo, tree)
	else
		error( "How did I get here?")
	end
	
	pinfo.cols.protocol = "DX"
	return true
end

-----------------------------------------------------------------------------
-- Heuristic dissector
-----------------------------------------------------------------------------
local function heur_dissect( tvb, pinfo, tree)
	local len = tvb:len()

	if len < DX_MIN_MSG_SZ then return false end
	if not looks_like_dxcluster( tvb) and not looks_like_wcy( tvb) and not looks_like_wwv( tvb) then return false end

	return dx.dissector( tvb, pinfo, tree)
end

-- DXCluster over TCP
local KNOWN_PORTS = { [23] = true, [7300] = true, [8000] = true, [9000] = true }

local function heur_tcp_dissect( tvb, pinfo, tree)
	-- Skip Irrelevant
	if ( KNOWN_PORTS[pinfo.dst_port] == nil) and (KNOWN_PORTS[pinfo.src_port] == nil) then return false end
	if not looks_like_dxcluster( tvb) and not looks_like_wcy( tvb) and not looks_like_wwv( tvb) then return false end
	
	pinfo.conversation = dx
	return dx.dissector( tvb, pinfo, tree)
end

-----------------------------------------------------------------------------
-- Heuristic dissector registration
-----------------------------------------------------------------------------
local hreg_ok, hreg_err = pcall( function()
	dx:register_heuristic( "ax25_nol3", heur_dissect)
end)
if not hreg_ok then print("dxcluster: heuristic registration failed: " .. hreg_err) end

dx:register_heuristic( "tcp", heur_tcp_dissect)
