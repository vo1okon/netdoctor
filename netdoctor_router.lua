-- Auto-generated zero-restart domain -> strategy router
local _ROUTES_TSV = "C:/Users/2BA0~1/GEMINI~1/ANTIGR~1/scratch/NETDOC~1/DPI_RO~1.TSV"
local _ROUTES_VER = "C:/Users/2BA0~1/GEMINI~1/ANTIGR~1/scratch/NETDOC~1/DPI_RO~1.VER"
local _NETDOCTOR_ROUTES = {}
local _NETDOCTOR_VER = ""
local _NETDOCTOR_LAST_CHECK = 0
local _NETDOCTOR_LAST_ERR = ""

local function _router_log(msg)
	if io and io.stderr then
		io.stderr:write("netdoctor_router: " .. tostring(msg) .. "\n")
		io.stderr:flush()
	end
end

local function _log_err_once(err_msg)
	if _NETDOCTOR_LAST_ERR ~= err_msg then
		_NETDOCTOR_LAST_ERR = err_msg
		_router_log(err_msg)
	end
end

local function _reload_routes_if_needed(force)
	local now = os.time()
	if not force and (now - _NETDOCTOR_LAST_CHECK) < 1 then
		return
	end
	_NETDOCTOR_LAST_CHECK = now
	local vf, verr = io.open(_ROUTES_VER, "r")
	if not vf then
		_log_err_once("ERROR opening ver '" .. _ROUTES_VER .. "': " .. tostring(verr))
		return
	end
	local ver = (vf:read("*l") or ""):gsub("\r+$", "")
	vf:close()
	if ver == "" or ver == _NETDOCTOR_VER then
		return
	end
	local tf, terr = io.open(_ROUTES_TSV, "r")
	if not tf then
		_log_err_once("ERROR opening tsv '" .. _ROUTES_TSV .. "': " .. tostring(terr))
		return
	end
	local fresh = {}
	local cnt = 0
	for line in tf:lines() do
		local clean = line:gsub("\r+$", "")
		local dom, sid = string.match(clean, "^([^\t]+)\t(%d+)%s*$")
		if dom and sid then
			fresh[string.lower(dom)] = tonumber(sid)
			cnt = cnt + 1
		end
	end
	tf:close()
	local first_load = (_NETDOCTOR_VER == "")
	_NETDOCTOR_ROUTES = fresh
	_NETDOCTOR_VER = ver
	_NETDOCTOR_LAST_ERR = ""
	_router_log((first_load and "loaded " or "reloaded ") .. tostring(cnt) .. " routes (ver=" .. ver .. ") from " .. _ROUTES_TSV)
end

local function _lookup_route(host)
	if not host or host == "" then return nil end
	local cur = string.lower(host)
	while cur and cur ~= "" do
		local sid = _NETDOCTOR_ROUTES[cur]
		if sid ~= nil then return sid end
		local dot = string.find(cur, ".", 1, true)
		if not dot then break end
		cur = string.sub(cur, dot + 1)
	end
	return nil
end

_reload_routes_if_needed(true)

function netdoctor_router(ctx, desync)
	orchestrate(ctx, desync)
	if desync.dis and desync.dis.tcp then
		local sp = tonumber(desync.dis.tcp.th_sport) or 0
		local dp = tonumber(desync.dis.tcp.th_dport) or 0
		if (sp >= 62000 and sp <= 62999) or (dp >= 62000 and dp <= 62999) then
			plan_clear(desync)
			return VERDICT_PASS
		end
	end
	_reload_routes_if_needed(false)
	local host = desync.track and desync.track.hostname or nil
	local chosen = _lookup_route(host)
	if chosen == 0 then
		plan_clear(desync)
		return VERDICT_PASS
	end
	if not chosen then
		if not desync.track then
			plan_clear(desync)
			return VERDICT_PASS
		end
		local hrec = automate_host_record(desync)
		if not hrec then
			plan_clear(desync)
			return VERDICT_PASS
		end
		if not hrec.nstrategy then hrec.nstrategy = 1 end
		local crec = automate_conn_record(desync)
		if crec and automate_failure_check(desync, hrec, crec) then
			local max_s = tonumber(desync.arg and desync.arg.max_strategy) or 1
			if max_s > 0 then
				hrec.nstrategy = (hrec.nstrategy % max_s) + 1
			end
		end
		chosen = hrec.nstrategy
	end
	local verdict = VERDICT_PASS
	while true do
		local instance = plan_instance_pop(desync)
		if not instance then break end
		if instance.arg.strategy and tonumber(instance.arg.strategy) == chosen then
			verdict = plan_instance_execute(desync, verdict, instance)
		end
	end
	return verdict
end
