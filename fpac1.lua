-- fpac1.lua - FPAC/1 Neighbor Advertisement
-- Ref URL: https://f6bvp.org/fpac-protocols.html#fpac1-announcement
-- Requires Wireshark >= 5.1 for Heuristic decoding in ax25_nol3

local protoname_short = "fpac1"
local protoname_long  = "FPAC/1 Neighbor Advertisement"
local fpac1 = Proto( protoname_short, protoname_long)

-- Minimal "realistic" FPAC/1 NA, length 27:
-- FPAC/1 L2=x L3=x NUA=########## V=x RT=1$
-- FPAC/1 L3=x NUA=##########$
local FPAC_MIN_FRAME_SZ = 27

-----------------------------------------------------------------------------
-- Protocol Fields
-----------------------------------------------------------------------------
local bool_map = { [0] = "No", [1] = "Yes" }
local pf = {
	sign   = ProtoField.string( protoname_short .. ".sign"  , "Signature"              , base.ASCII),
	l2call = ProtoField.string( protoname_short .. ".l2call", "Layer 2 callsign"       , base.ASCII),
	l3call = ProtoField.string( protoname_short .. ".l3call", "Layer 3 callsign"       , base.ASCII),
	nua    = ProtoField.uint64( protoname_short .. ".nua"   , "ROSE address"           , base.DEC),
	pgmver = ProtoField.string( protoname_short .. ".pgmver", "Program version"        , base.ASCII),
	rt     = ProtoField.uint8 ( protoname_short .. ".rt"    , "Active routing process" , base.DEC, bool_map),
}
fpac1.fields = pf

local ef = {
	deducted   = ProtoExpert.new( protoname_short ..".expert.deducted"    , "Deducted field"       , expert.group.ASSUMPTION , expert.severity.NOTE),
	unicast    = ProtoExpert.new( protoname_short ..".expert.unicast"     , "Unicast frame"        , expert.group.PROTOCOL   , expert.severity.NOTE),
	malformed  = ProtoExpert.new( protoname_short ..".expert.malformed"   , "Malformed field"      , expert.group.MALFORMED  , expert.severity.ERROR),
	undecoded  = ProtoExpert.new( protoname_short ..".expert.undocumented", "Undocumented field"   , expert.group.UNDECODED  , expert.severity.WARN),
}
fpac1.experts = ef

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
local function tokenize_fpac1_sentence( tvb)
	local tokens = {}
	local str = tvb:raw()
	local first = true
	for pos, tok in str:gmatch( "()([^ ]*)[ \r]") do
		if first then 
			first = false
		else
			tokens[#tokens + 1] = tvb:range(pos - 1, #tok)
		end
	end
	return tokens
end

local function dissect_pdu( tvb, pinfo, tree)
	local subtree = tree:add( fpac1, tvb )
	subtree:add( pf.sign, tvb( 0, 7))

	local advert = {
		l2call  = nil,
		l3call  = nil,
		nua     = nil,
		pgmver  = nil,
		rt      = nil,
	}

	for k, arg in pairs( tokenize_fpac1_sentence( tvb)) do
		local key, val = arg:raw():match( "^([^=]+)=(.*)$")
		if not key then
			subtree:add_tvb_expert_info( ef.malformed, arg)
		else
			local val_tvb = arg( key:len()+1)
			if  key == "L2"  then
				advert.l2call = val_tvb:string()
				subtree:add( pf.l2call, val_tvb )
				
			elseif key == "L3"  then 
				advert.l3call = val_tvb:string()
				subtree:add( pf.l3call, val_tvb)
				
			elseif key == "NUA" then
				if ( val:len() == 10 and val:match("^%d+$") ) then
					advert.nua = UInt64(val)
					subtree:add( pf.nua, val_tvb, advert.nua)
				else
					subtree:add_tvb_expert_info( ef.malformed, arg)
				end
				
			elseif key == "V"   then
				advert.pgmver = val_tvb:string()
				subtree:add( pf.pgmver, val_tvb)
				
			elseif key == "RT"  then
				if( val == "0" or val == "1" ) then
					advert.rt = tonumber( val)
					subtree:add( pf.rt, val_tvb, advert.rt)
				else
					subtree:add_tvb_expert_info( ef.malformed, arg)
				end
			else
				-- Add malformed expert info
				subtree:add_tvb_expert_info( ef.undecoded, arg)
			end
		end
	end

	-- Infer L2Call from ax25.src if field was non-existent
	if advert.l2call == nil then
		local ax25_src = f_ax25_src()
		advert.l2call = tostring( ax25_src)

		local l2c = subtree:add( pf.l2call, tvb( 7, 0), advert.l2call)
		l2c:add_proto_expert_info( ef.deducted)
	end

	-- Only mandate L3Call and NUA, L2Call can be derived with ax25.src, and the 2 other fields are informative
	if advert.l3call ~= nil and advert.nua ~= nil then
		pinfo.cols.info = "Neighbor advertisement - " .. tvb( 7, tvb:len()-8):string()
	else
		pinfo.cols.info = "Neighbor advertisement [Malformed]"
		subtree:add_tvb_expert_info( ef.malformed, tvb( 7))
	end
end

-- Main dissector
function fpac1.dissector(tvb, pinfo, tree)
	if tvb:len() < FPAC_MIN_FRAME_SZ then return false end
	local pid = f_ax25_pid()

	if not pid or pid.value ~= 0xf0 then return false end
	
	pinfo.cols.protocol = fpac1.name:upper()
	dissect_pdu( tvb, pinfo, tree)

	return true
end

-----------------------------------------------------------------------------
-- Heuristic dissector
-----------------------------------------------------------------------------
local function heur_dissect(tvb, pinfo, tree)
	local len = tvb:len()
	local ctl = f_ax25_ctl()

	if len < FPAC_MIN_FRAME_SZ then return false end
	if not ctl or ctl.value ~= 0x03 then return false end -- Not an AX.25 UI frame
	--if tostring( f_ax25_dst()) ~= "QST" then return false end
	if tvb( 0, 7):string() ~= "FPAC/1 " then return false end
	if tvb( len-1, 1):uint() ~= 0x0d then return false end

	return fpac1.dissector( tvb, pinfo, tree)
end

-----------------------------------------------------------------------------
-- Heuristic dissector registration
-----------------------------------------------------------------------------
local hreg_ok, hreg_err = pcall( function()
	fpac1:register_heuristic( "ax25_nol3", heur_dissect)
end)
if not hreg_ok then print("fpac1: heuristic registration failed: " .. hreg_err) end
