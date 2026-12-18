"""mitmproxy addon: send Claude Code's /v1/messages* to a local `aivo serve`.

Every other api.anthropic.com request goes to Anthropic unchanged; other hosts
are never decrypted (`--allow-hosts` in run.sh). Every decision is a JSON line
in $RCX_LOG, which is the experiment's evidence.
"""

import json
import os
import time

from mitmproxy import http

ANTHROPIC = "api.anthropic.com"
SERVE_PORT = int(os.environ["RCX_SERVE_PORT"])
LOG_PATH = os.environ["RCX_LOG"]
INJECT = os.environ["RCX_INJECT_MODELS"] == "1"
MODELS = [m for m in os.environ["RCX_MODELS"].split(",") if m]


def log(**rec) -> None:
    rec["ts"] = round(time.time(), 3)
    with open(LOG_PATH, "a") as f:
        f.write(json.dumps(rec) + "\n")


def is_routed(flow: http.HTTPFlow) -> bool:
    return flow.metadata.get("rcx_routed", False)


def is_bootstrap(flow: http.HTTPFlow) -> bool:
    return flow.request.host == ANTHROPIC and flow.request.path.startswith(
        "/api/claude_cli/bootstrap"
    )


def describe_messages_body(raw: bytes) -> dict:
    try:
        body = json.loads(raw)
    except ValueError as e:
        return {"body_parse_error": str(e)}
    tools = body.get("tools") or []
    return {
        "model": body.get("model"),
        "stream": body.get("stream"),
        "keys": sorted(body.keys()),
        # Tools without a "type" are client tools; a typed one (web_search_…,
        # code_execution_…) runs on Anthropic's servers.
        "server_tools": sorted({t["type"] for t in tools if t.get("type", "custom") != "custom"}),
        "n_tools": len(tools),
    }


def request(flow: http.HTTPFlow) -> None:
    req = flow.request
    if req.host != ANTHROPIC:
        return
    if req.path.startswith("/v1/messages"):
        log(
            kind="ROUTE",
            method=req.method,
            path=req.path[:120],
            betas=req.headers.get("anthropic-beta", ""),
            auth="bearer" if "authorization" in req.headers else ("x-api-key" if "x-api-key" in req.headers else "none"),
            **describe_messages_body(req.get_content(strict=False) or b""),
        )
        flow.metadata["rcx_routed"] = True
        req.scheme = "http"
        req.host = "127.0.0.1"
        req.port = SERVE_PORT
        # aivo serve runs without --auth-token; the subscription bearer must not leave.
        req.headers.pop("authorization", None)
        req.headers.pop("x-api-key", None)
        return
    if is_bootstrap(flow):
        # Plaintext response, so response() can rewrite the JSON.
        req.headers.pop("accept-encoding", None)
    log(kind="DIRECT", method=req.method, path=req.path[:120])


def responseheaders(flow: http.HTTPFlow) -> None:
    # Buffer only what we inspect: bootstrap (rewritten) and routed errors (logged).
    # Everything else streams, or SSE replies and Remote Control long polls stall.
    if is_bootstrap(flow):
        return
    if is_routed(flow) and flow.response.status_code >= 400:
        return
    flow.response.stream = True


def response(flow: http.HTTPFlow) -> None:
    resp = flow.response
    if is_routed(flow):
        rec = {"kind": "ROUTE-RESP", "path": flow.request.path[:120], "status": resp.status_code}
        if resp.status_code >= 400:
            rec["error_body"] = (resp.get_text(strict=False) or "")[:2000]
        log(**rec)
        return
    if flow.request.host == ANTHROPIC and resp.status_code >= 400:
        log(kind="DIRECT-ERR", path=flow.request.path[:120], status=resp.status_code)
    if not is_bootstrap(flow) or resp.status_code != 200:
        return
    body = json.loads(resp.get_text())
    opts = body.get("additional_model_options") or []
    log(
        kind="BOOTSTRAP",
        query=flow.request.query.fields[:5] if flow.request.query else [],
        keys=sorted(body.keys()),
        anthropic_models=[o.get("model") for o in opts],
        injected=INJECT,
    )
    if not INJECT:
        return
    have = {o.get("model") for o in opts}
    for m in MODELS:
        if m not in have:
            opts.append({"model": m, "name": m, "description": "via aivo", "disabled_reason": None})
    body["additional_model_options"] = opts
    resp.set_text(json.dumps(body))
    resp.headers.pop("content-encoding", None)
