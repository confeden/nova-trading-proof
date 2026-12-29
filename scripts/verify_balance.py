"""Independent T-Invest balance verifier (pure Python stdlib, zero external deps).

Fetches ONLY:
  1. Total portfolio balance (RUB) from OperationsService/GetPortfolio
  2. External deposits & withdrawals (INPUT / OUTPUT) from OperationsService/GetOperationsByCursor
  3. TMON@ daily candles from MarketDataService/GetCandles for the risk-free benchmark line

Strictly discards positions, tickers, trades, and broker account ID in memory.
Uses pinned Russian Trusted Root CA certificate (checked by SHA-256 before TLS calls).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

API_BASE = "https://invest-public-api.tbank.ru/rest"
TMON_FIGI = "TCS70A106DL2"
ACCOUNT_START_UTC = "2026-12-01T00:00:00Z"

REPO_ROOT = Path(__file__).resolve().parents[1]
CA_FILE = REPO_ROOT / "certs" / "RussianTrustedRootCA.pem"
CA_SHA256 = "fe0a709168455c86e794f19e1624269d27ac2e3489e39ba4ccd979912cc2f67b"
HISTORY_FILE = REPO_ROOT / "docs" / "history.json"


def _verify_ca_pin(ca_path: Path, expected_sha256: str) -> str:
    if not ca_path.is_file():
        raise FileNotFoundError(f"Missing CA certificate file: {ca_path}")
    actual = hashlib.sha256(ca_path.read_bytes()).hexdigest().lower()
    if actual != expected_sha256.lower():
        raise RuntimeError(f"CA SHA-256 mismatch: expected {expected_sha256}, got {actual}")
    return actual


def _money_to_float(obj: Any) -> float:
    if not isinstance(obj, dict):
        return 0.0
    units = int(obj.get("units") or 0)
    nano = int(obj.get("nano") or 0)
    return float(units) + float(nano) / 1_000_000_000.0


def _parse_iso_utc(raw: str) -> datetime:
    s = str(raw or "").strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _make_ssl_ctx(ca_path: Path) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _post_json(
    service_method: str,
    payload: dict[str, Any],
    token: str,
    ssl_ctx: ssl.SSLContext,
    timeout: int = 20,
) -> tuple[dict[str, Any], str]:
    url = f"{API_BASE}/{service_method}"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": "nova-trading-proof/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            date_hdr = resp.headers.get("Date") or ""
            return json.loads(raw), date_hdr
    except urllib.error.HTTPError as exc:
        # Do not dump response bodies that could contain sensitive context; status code suffices.
        raise RuntimeError(f"T-Invest API {service_method} HTTP {exc.code}") from None


def _resolve_account_id(token: str, ssl_ctx: ssl.SSLContext, configured_id: str) -> str:
    acct = (configured_id or "").strip()
    if acct:
        return acct
    body, _ = _post_json(
        "tinkoff.public.invest.api.contract.v1.UsersService/GetAccounts",
        {"status": "ACCOUNT_STATUS_OPEN"},
        token,
        ssl_ctx,
    )
    accounts = [a for a in (body.get("accounts") or []) if isinstance(a, dict) and a.get("id")]
    if not accounts:
        raise RuntimeError("No open accounts accessible by this token")
    if len(accounts) > 1:
        raise RuntimeError(f"Token has access to {len(accounts)} accounts; set TINVEST_ACCOUNT_ID secret")
    return str(accounts[0]["id"])


def _fetch_portfolio_total(token: str, account_id: str, ssl_ctx: ssl.SSLContext) -> tuple[float, str]:
    body, date_hdr = _post_json(
        "tinkoff.public.invest.api.contract.v1.OperationsService/GetPortfolio",
        {"accountId": account_id, "currency": "RUB"},
        token,
        ssl_ctx,
    )
    total = _money_to_float(body.get("totalAmountPortfolio"))
    # Explicitly drop positions/other fields by returning only the scalar balance and Date header.
    if not math.isfinite(total) or total <= 0.0:
        raise RuntimeError("Invalid totalAmountPortfolio returned by API")
    return round(total, 2), date_hdr


def _fetch_cashflows(
    token: str,
    account_id: str,
    ssl_ctx: ssl.SSLContext,
    now_utc: datetime,
) -> tuple[float, list[dict[str, Any]]]:
    events: list[dict[str, Any]] = []
    net_total = 0.0
    cursor = ""
    to_iso = (now_utc + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")

    for _ in range(25):
        payload: dict[str, Any] = {
            "accountId": account_id,
            "from": ACCOUNT_START_UTC,
            "to": to_iso,
            "operationTypes": ["OPERATION_TYPE_INPUT", "OPERATION_TYPE_OUTPUT"],
            "state": "OPERATION_STATE_EXECUTED",
            "limit": 1000,
        }
        if cursor:
            payload["cursor"] = cursor
        body, _ = _post_json(
            "tinkoff.public.invest.api.contract.v1.OperationsService/GetOperationsByCursor",
            payload,
            token,
            ssl_ctx,
        )
        for item in body.get("items") or []:
            if not isinstance(item, dict):
                continue
            op_type = str(item.get("type") or "")
            if op_type not in ("OPERATION_TYPE_INPUT", "OPERATION_TYPE_OUTPUT"):
                continue
            amt = _money_to_float(item.get("payment"))
            if abs(amt) < 1e-6:
                continue
            net_total += amt
            dt_str = str(item.get("date") or "")[:10]
            events.append({
                "date": dt_str,
                "type": "deposit" if op_type == "OPERATION_TYPE_INPUT" else "withdrawal",
                "amount_rub": round(amt, 2),
            })
        if not body.get("hasNext"):
            break
        cursor = str(body.get("nextCursor") or "")
        if not cursor:
            break

    events.sort(key=lambda e: (e["date"], e["type"], e["amount_rub"]))
    return round(net_total, 2), events


def _fetch_tmon_info(token: str, ssl_ctx: ssl.SSLContext, now_utc: datetime) -> tuple[float, float]:
    """Return `(latest_tmon_close, trailing_30d_annual_rate_pct)`."""
    from_iso = (now_utc - timedelta(days=35)).strftime("%Y-%m-%dT%H:%M:%SZ")
    to_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    body, _ = _post_json(
        "tinkoff.public.invest.api.contract.v1.MarketDataService/GetCandles",
        {
            "instrumentId": TMON_FIGI,
            "from": from_iso,
            "to": to_iso,
            "interval": "CANDLE_INTERVAL_DAY",
        },
        token,
        ssl_ctx,
    )
    candles = []
    for c in body.get("candles") or []:
        if not isinstance(c, dict):
            continue
        close = _money_to_float(c.get("close"))
        t_raw = c.get("time")
        if close > 0.0 and t_raw:
            candles.append((_parse_iso_utc(t_raw).timestamp(), close))
    candles.sort(key=lambda x: x[0])
    if not candles:
        return 0.0, 13.0
    t_last, c_last = candles[-1]
    cut_30 = t_last - 30.0 * 86400.0
    sub_30 = [(t, c) for t, c in candles if t >= cut_30]
    if len(sub_30) < 2:
        sub_30 = candles
    t_0, c_0 = sub_30[0]
    dt_days = max(1.0, (t_last - t_0) / 86400.0)
    r_ann = (c_last / c_0) ** (365.0 / dt_days) - 1.0 if (t_last > t_0 and c_0 > 0.0) else 0.13
    if not math.isfinite(r_ann) or not (0.0 < r_ann < 1.0):
        r_ann = 0.13
    return round(c_last, 4), round(r_ann * 100.0, 2)


def _load_history(path: Path) -> dict[str, Any]:
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("points"), list):
                return data
        except (OSError, ValueError):
            pass
    return {
        "schema_version": 1,
        "updated_utc": None,
        "account_fingerprint": "",
        "ca_sha256": CA_SHA256,
        "tmon_figi": TMON_FIGI,
        "tmon_annual_rate_pct": 13.0,
        "peak_balance_rub": 0.0,
        "max_dd_pct": 0.0,
        "latest": None,
        "cashflow_events": [],
        "points": [],
    }


def append_and_recompute(
    history: dict[str, Any],
    *,
    ts: int,
    date_utc: str,
    server_date_header: str,
    balance_rub: float,
    net_deposits_rub: float,
    cashflow_events: list[dict[str, Any]],
    tmon_close: float,
    tmon_annual_rate_pct: float,
    account_fingerprint: str,
    ca_sha256: str,
    run_id: str,
    run_url: str,
    commit_sha: str,
) -> dict[str, Any]:
    points = [p for p in (history.get("points") or []) if isinstance(p, dict) and p.get("ts") != ts]
    entry: dict[str, Any] = {
        "ts": int(ts),
        "date_utc": date_utc,
        "server_date_header": server_date_header,
        "balance_rub": round(float(balance_rub), 2),
        "net_deposits_rub": round(float(net_deposits_rub), 2),
        "tmon_close": round(float(tmon_close), 4),
        "run_id": str(run_id or ""),
        "run_url": str(run_url or ""),
        "commit_sha": str(commit_sha or "")[:12],
    }
    points.append(entry)
    points.sort(key=lambda p: int(p["ts"]))

    r_ann = max(0.0, float(tmon_annual_rate_pct) / 100.0)
    span_days = max(0.0, (int(points[-1]["ts"]) - int(points[0]["ts"])) / 86400.0)
    use_tmon_close = (
        span_days >= 3.0
        and float(points[0].get("tmon_close") or 0.0) > 0.0
        and float(points[-1].get("tmon_close") or 0.0) > 0.0
    )

    tmon_eq = float(points[0]["net_deposits_rub"] or points[0]["balance_rub"])
    prev_ts = int(points[0]["ts"])
    prev_dep = float(points[0]["net_deposits_rub"] or points[0]["balance_rub"])
    prev_tc = float(points[0].get("tmon_close") or 0.0)

    peak_bal = 0.0
    max_dd = 0.0
    for idx, p in enumerate(points):
        cur_ts = int(p["ts"])
        cur_bal = float(p["balance_rub"])
        cur_dep = float(p["net_deposits_rub"] or cur_bal)
        cur_tc = float(p.get("tmon_close") or 0.0)

        if idx == 0:
            tmon_eq = cur_dep if cur_dep > 0.0 else cur_bal
        else:
            if use_tmon_close and prev_tc > 0.0 and cur_tc > 0.0:
                growth = cur_tc / prev_tc
            else:
                dt_years = max(0.0, (cur_ts - prev_ts) / (365.0 * 86400.0))
                growth = (1.0 + r_ann) ** dt_years
            tmon_eq = tmon_eq * growth + (cur_dep - prev_dep)
            prev_ts = cur_ts
            prev_dep = cur_dep
            if cur_tc > 0.0:
                prev_tc = cur_tc

        denom = cur_dep if cur_dep > 0.0 else float(points[0]["net_deposits_rub"] or cur_bal)
        profit_rub = cur_bal - denom
        profit_pct = (profit_rub / denom * 100.0) if denom > 0.0 else 0.0
        tmon_ret_pct = ((tmon_eq - denom) / denom * 100.0) if denom > 0.0 else 0.0
        alpha_rub = cur_bal - tmon_eq
        alpha_pct = profit_pct - tmon_ret_pct

        p["profit_rub"] = round(profit_rub, 2)
        p["profit_pct"] = round(profit_pct, 4)
        p["tmon_equity_rub"] = round(tmon_eq, 2)
        p["tmon_return_pct"] = round(tmon_ret_pct, 4)
        p["alpha_rub"] = round(alpha_rub, 2)
        p["alpha_pct"] = round(alpha_pct, 4)

        if cur_bal > peak_bal:
            peak_bal = cur_bal
        if peak_bal > 0.0:
            dd = (peak_bal - cur_bal) / peak_bal * 100.0
            if dd > max_dd:
                max_dd = dd

    return {
        "schema_version": 1,
        "updated_utc": date_utc,
        "account_fingerprint": account_fingerprint,
        "ca_sha256": ca_sha256,
        "tmon_figi": TMON_FIGI,
        "tmon_annual_rate_pct": round(float(tmon_annual_rate_pct), 2),
        "peak_balance_rub": round(peak_bal, 2),
        "max_dd_pct": round(max_dd, 4),
        "latest": dict(points[-1]),
        "cashflow_events": cashflow_events,
        "points": points,
    }


def _write_json_atomic(path: Path, data: dict[str, Any]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    tmp = path.with_name(f"{path.name}.tmp")
    tmp.write_text(raw, encoding="utf-8")
    os.replace(tmp, path)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def main() -> int:
    token = (os.environ.get("TINVEST_RO_TOKEN") or "").strip()
    if not token:
        print("ERROR: TINVEST_RO_TOKEN secret is not set", file=sys.stderr)
        return 1

    ca_digest = _verify_ca_pin(CA_FILE, CA_SHA256)
    ssl_ctx = _make_ssl_ctx(CA_FILE)

    account_id = _resolve_account_id(token, ssl_ctx, os.environ.get("TINVEST_ACCOUNT_ID", ""))
    fingerprint = hashlib.sha256(f"tbank-ro:{account_id}".encode("utf-8")).hexdigest()[:12]

    now_utc = datetime.now(timezone.utc)
    balance_rub, server_date = _fetch_portfolio_total(token, account_id, ssl_ctx)
    net_deposits_rub, cashflow_events = _fetch_cashflows(token, account_id, ssl_ctx, now_utc)
    tmon_close, tmon_annual_rate_pct = _fetch_tmon_info(token, ssl_ctx, now_utc)

    run_id = (os.environ.get("GITHUB_RUN_ID") or "").strip()
    repo = (os.environ.get("GITHUB_REPOSITORY") or "").strip()
    commit_sha = (os.environ.get("GITHUB_SHA") or "").strip()
    run_url = f"https://github.com/{repo}/actions/runs/{run_id}" if (repo and run_id) else ""

    history = _load_history(HISTORY_FILE)
    updated = append_and_recompute(
        history,
        ts=int(now_utc.timestamp()),
        date_utc=now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        server_date_header=server_date,
        balance_rub=balance_rub,
        net_deposits_rub=net_deposits_rub,
        cashflow_events=cashflow_events,
        tmon_close=tmon_close,
        tmon_annual_rate_pct=tmon_annual_rate_pct,
        account_fingerprint=fingerprint,
        ca_sha256=ca_digest,
        run_id=run_id,
        run_url=run_url,
        commit_sha=commit_sha,
    )
    out_sha = _write_json_atomic(HISTORY_FILE, updated)
    lat = updated["latest"]

    print("=== T-INVEST VERIFIED BALANCE ===")
    print(f"UTC:                 {lat['date_utc']}")
    print(f"T-Bank Date header:  {server_date}")
    print(f"TLS CA SHA-256:      {ca_digest}")
    print(f"Account fingerprint: {fingerprint}")
    print(f"Balance (RUB):       {lat['balance_rub']:.2f}")
    print(f"Net deposits (RUB):  {lat['net_deposits_rub']:.2f} ({len(cashflow_events)} ops)")
    print(f"Profit (RUB / %):    {lat['profit_rub']:+.2f} / {lat['profit_pct']:+.2f}%")
    print(f"TMON@ ref (%/yr):    {updated['tmon_annual_rate_pct']:.2f}% (close={tmon_close:.4f})")
    print(f"Alpha vs TMON@:      {lat['alpha_rub']:+.2f} RUB / {lat['alpha_pct']:+.2f}%")
    print(f"history.json points: {len(updated['points'])}")
    print(f"history.json SHA256: {out_sha}")
    if run_url:
        print(f"Run URL:             {run_url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
