-- aprs-udef-test.lua - DXCluster PC Packet Cluster Protocol

local protoname_short = "udef_tst"
local protoname_long  = "APRS User-Defined Test protocol"
local udef_tst = Proto( protoname_short, protoname_long)

-----------------------------------------------------------------------------
-- Protocol Fields
-----------------------------------------------------------------------------
local pf = {
	magic   = ProtoField.string( protoname_short .. ".magic"   , "Magic header" , base.ASCII),
	message = ProtoField.string( protoname_short .. ".message" , "Encapsulated message" , base.ASCII),
}
udef_tst.fields = pf

local ef = {
}
udef_tst.experts = ef

-----------------------------------------------------------------------------
-- Heuristic trigger
-----------------------------------------------------------------------------
local function looks_like_udef_tst(tvb)
    if tvb:len() < 5 then return false end
    if tvb(0, 5):string():upper() ~= "TEST " then return false end
    return true
end

-----------------------------------------------------------------------------
-- Dissector function
-----------------------------------------------------------------------------
local function dissect_pdu( tvb, pinfo, tree)
	local topic = tvb(2, 2):uint()
	local routing_type = nil
	
    local subtree = tree:add( udef_tst, tvb)
	subtree:add( pf.magic, tvb( 0, 5))
	if tvb:len() > 5 then
		subtree:add( pf.message, tvb( 5))
	end
	
	pinfo.cols.protocol = udef_tst.name:upper()
    pinfo.cols.info = "My User-defined protocol"	
	return tvb:len()
end

-- Main dissector
function udef_tst.dissector(tvb, pinfo, tree)
    if not looks_like_udef_tst( tvb) then return false end
    return dissect_pdu(tvb, pinfo, tree)
end

-----------------------------------------------------------------------------
-- Heuristic dissector
-----------------------------------------------------------------------------
local function heur_dissect( tvb, pinfo, tree)
    if not looks_like_udef_tst( tvb) then return false end
    return dissect_pdu(tvb, pinfo, tree)
end

-----------------------------------------------------------------------------
-- Heuristic dissector registration
-----------------------------------------------------------------------------
local hreg_ok, hreg_err = pcall( function()
	udef_tst:register_heuristic( "aprs.user_defined", heur_dissect)
end)
if not hreg_ok then print("udef_tst: heuristic registration failed: " .. hreg_err) end
