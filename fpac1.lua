-- fpac1.lua - FPAC/1 Neighbor Advertisement
-- Ref URL: https://f6bvp.org/fpac-protocols.html#fpac1-announcement
-- Requires Wireshark >= 5.1 for Heuristic decoding in ax25_nol3

local protoname_short = "fpac1"
local protoname_long  = "FPAC/1 Neighbor Advertisement"
local fpac1 = Proto( protoname_short, protoname_long)

-- Minimal "realistic" FPAC/1 NA, length 41:
-- FPAC/1 L2=x L3=x NUA=########## V=x RT=1$
local FPAC_MIN_FRAME_SZ = 41

-----------------------------------------------------------------------------
-- Protocol Fields
-----------------------------------------------------------------------------
local bool_map = { [0] = "No", [1] = "Yes" }
local pf = {
	sign   = ProtoField.string( protoname_short .. ".sign"  , "Signature"              , base.ASCII),
	l2call = ProtoField.string( protoname_short .. ".l2call", "Layer 2 callsign"       , base.ASCII),
	l3call = ProtoField.string( protoname_short .. ".l3call", "Layer 3 callsign"       , base.ASCII),
	nua    = ProtoField.uint64( protoname_short .. ".nua"   , "ROSE callsign"          , base.DEC),
	pgmver = ProtoField.string( protoname_short .. ".pgmver", "Program version"        , base.ASCII),
	rt     = ProtoField.uint8 ( protoname_short .. ".rt"    , "Active routing process" , base.DEC, bool_map),
}
fpac1.fields = pf

local ef = {
	malformed  = ProtoExpert.new( "dxpc.expert.malformed"   , "Malformed field"      , expert.group.MALFORMED, expert.severity.ERROR),
	undecoded  = ProtoExpert.new( "dxpc.expert.undocumented", "Undocumented field"   , expert.group.UNDECODED, expert.severity.WARN),
}
fpac1.experts = ef

-----------------------------------------------------------------------------
-- AX.25 fields
-----------------------------------------------------------------------------
local f_ax25_ctl = Field.new("ax25.ctl")
local f_ax25_dst = Field.new("ax25.dst")
local f_ax25_pid = Field.new("ax25.pid")
-----------------------------------------------------------------------------
-- Utility functions
-----------------------------------------------------------------------------
local function tokenize_fpac1_sentence( tvb)
	local tokens = {}
	local str = tvb:raw()
	local first = true;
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
				local malf = subtree:add( "", arg)
				malf:add_proto_expert_info( ef.malformed)
			end
			
		elseif key == "V"   then
			advert.pgmver = val_tvb:string()
			subtree:add( pf.pgmver, val_tvb)
			
		elseif key == "RT"  then
			if( val == "0" or val == "1" ) then
				advert.rt = tonumber( val)
				subtree:add( pf.rt, val_tvb, advert.rt)
			else
				local malf = subtree:add( "", arg)
				malf:add_proto_expert_info( ef.malformed)
			end
		else
			-- Add malformed expert info
			local unk_entr = subtree:add( "[Undocumented Entry]", arg)
			unk_entr:add_proto_expert_info( ef.undecoded)
		end
	end
	if advert.l2call ~= nil and advert.l3call ~= nil and advert.nua ~= nil and advert.pgmver ~= nil and advert.rt ~= nil then
		pinfo.cols.info = "Neighbour advertisement - " .. tvb( 7, tvb():len()-8):string()
	else
		pinfo.cols.info = "Neighbour advertisement [Malformed]"
		subtree:add_proto_expert_info( ef.malformed)
	end
end

-- Main dissector
function fpac1.dissector(tvb, pinfo, tree)
    if tvb:len() < FPAC_MIN_FRAME_SZ then return false end
	if f_ax25_pid().value ~= 0xf0 then return false end
	
    pinfo.cols.protocol = fpac1.name:upper()
    pinfo.cols.info:clear()
    dissect_pdu( tvb, pinfo, tree)
	
    return true
end

-----------------------------------------------------------------------------
-- Heuristic dissector
-----------------------------------------------------------------------------
local function heur_dissect(tvb, pinfo, tree)
	local len = tvb:len()
	
	if len < FPAC_MIN_FRAME_SZ then return false end
	if f_ax25_ctl().value ~= 0x03 then return false end -- AX.25 UI frame
	if tostring( f_ax25_dst()) ~= "QST" then return false end
	if tvb( 0, 7):string() ~= "FPAC/1 " then return false end
	if tvb( len-1, 1):uint() ~= 0x0d then return false end

	fpac1.dissector( tvb, pinfo, tree)
	return true
end

-----------------------------------------------------------------------------
-- Heuristic dissector registration
-----------------------------------------------------------------------------
local _, _ = pcall( function()
	fpac1:register_heuristic( "ax25_nol3", heur_dissect)
end)
