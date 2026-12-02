#!/usr/bin/env python3
"""
Cloudflare Edge & Traffic Analytics Monitor for firmarpdfcertificado.com
Features:
  - Pre-flight credential verification (verifies rotated keys/tokens before running GraphQL)
  - Daily request volume time-series (real-time edge traffic)
  - HTTP status code distribution (200, 301, 404, 504)
  - Clean Top Content URLs (filters out CSS/JS/images)
  - Top 404 bot scanner probe targets
  - AI crawler tracking (GPTBot, bingbot, Googlebot)
  - Domestic Spain (ES) traffic & Top Countries breakdown
Usage:
  python3 scripts/check-cf-analytics.py [--days 7] [--verify-only]
  CLOUDFLARE_API_KEY="xxx" python3 scripts/check-cf-analytics.py
"""

import os
import sys
import json
import argparse
import urllib.request
import urllib.error
from datetime import datetime, timedelta, timezone

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MICRO_TOOLS_DIR = os.environ.get(
    "MICRO_TOOLS_DIR", os.path.join(os.path.dirname(PROJECT_DIR), "micro-tools")
)
CF_CREDS_FILE = os.environ.get(
    "CF_CREDS_FILE", os.path.join(MICRO_TOOLS_DIR, ".cloudflare_credentials.json")
)


def load_cf_creds():
    email = os.environ.get("CLOUDFLARE_EMAIL", "")
    key = os.environ.get("CLOUDFLARE_API_KEY", "")
    zone_id = os.environ.get("CLOUDFLARE_ZONE_ID", "")
    if os.path.exists(CF_CREDS_FILE):
        try:
            with open(CF_CREDS_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
                email = email or d.get("email", "")
                key = key or d.get("api_key", "")
                zone_id = zone_id or d.get("zone_id", "")
        except Exception:
            pass
    return email, key, zone_id

DEFAULT_EMAIL, DEFAULT_KEY, DEFAULT_ZONE_ID = load_cf_creds()
USER_AGENT = "CFAnalytics/1.0"


def make_request(url, headers, payload=None, timeout=15):
    """Executes an HTTP request using urllib with custom User-Agent to avoid Cloudflare WAF drops."""
    data = json.dumps(payload).encode("utf-8") if payload else None
    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8")), resp.status
    except urllib.error.HTTPError as e:
        try:
            err_json = json.loads(e.read().decode("utf-8"))
            return err_json, e.code
        except Exception:
            return {"error": str(e)}, e.code
    except Exception as e:
        return {"error": str(e)}, 0


def verify_credentials(email, key, token=None):
    """
    Pre-flight verification function:
    Verifies that the provided API key or API token is active and valid before running queries.
    Handles rotated keys gracefully.
    """
    print("🔍 [Pre-Flight] Verifying Cloudflare credentials...")

    # Case 1: Bearer Token provided
    if token:
        headers = {
            "Authorization": f"Bearer {token}",
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json"
        }
        res, status = make_request("https://api.cloudflare.com/client/v4/user/tokens/verify", headers)
        if status == 200 and res.get("success"):
            print("✅ Cloudflare API Token verified successfully!")
            return headers, "token"
        else:
            print(f"❌ Cloudflare API Token verification FAILED (HTTP {status}): {res.get('errors')}")
            return None, None

    # Case 2: Global API Key + Email
    headers = {
        "X-Auth-Email": email,
        "X-Auth-Key": key,
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json"
    }
    res, status = make_request("https://api.cloudflare.com/client/v4/user", headers)
    if status == 200 and res.get("success"):
        user_email = res.get("result", {}).get("email", email)
        user_id = res.get("result", {}).get("id", "unknown")
        print(f"✅ Cloudflare API Key verified! Authenticated as: {user_email} (User ID: {user_id[:8]}...)")
        return headers, "key"
    else:
        errs = res.get("errors", [{"message": "Unknown authentication failure"}])
        print(f"\n❌ Cloudflare Pre-Flight Verification FAILED (HTTP {status})!")
        print(f"   Error details: {errs}")
        print("\n💡 The API Key may have been rotated. To supply a new key, run:")
        print("   export CLOUDFLARE_API_KEY='your_new_key'")
        print("   export CLOUDFLARE_EMAIL='your_cloudflare_email'")
        print("   python3 scripts/check-cf-analytics.py\n")
        return None, None


def fetch_zone_analytics(headers, zone_id, days=7, all_paths=False):
    """Queries Cloudflare GraphQL API for traffic, status codes, top paths, and geography."""
    end_dt = datetime.now(timezone.utc)
    since_dt = end_dt - timedelta(days=days)
    since = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    until = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    post_fix_start = max(since, "2026-11-19T00:00:00Z")

    q = """
    query GetCFAnalytics($zoneTag: String!, $since: String!, $until: String!, $postFixStart: String!) {
      viewer {
        zones(filter: {zoneTag: $zoneTag}) {
          daily: httpRequestsAdaptiveGroups(
            limit: 30
            filter: { datetime_geq: $since, datetime_leq: $until }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { date }
          }
          statusCodes: httpRequestsAdaptiveGroups(
            limit: 12
            filter: { datetime_geq: $since, datetime_leq: $until }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { edgeResponseStatus }
          }
          eyeballStatusCodes: httpRequestsAdaptiveGroups(
            limit: 12
            filter: { datetime_geq: $since, datetime_leq: $until, requestSource: "eyeball" }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { edgeResponseStatus }
          }
          top200Paths: httpRequestsAdaptiveGroups(
            limit: 30
            filter: { datetime_geq: $since, datetime_leq: $until, edgeResponseStatus: 200 }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { clientRequestPath }
          }
          top404Paths: httpRequestsAdaptiveGroups(
            limit: 10
            filter: { datetime_geq: $since, datetime_leq: $until, edgeResponseStatus: 404 }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { clientRequestPath }
          }
          null404s: httpRequestsAdaptiveGroups(
            limit: 20
            filter: { datetime_geq: $since, datetime_leq: $until, edgeResponseStatus: 404, clientRequestPath_like: "%/null%" }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { clientRequestPath clientCountryName userAgent }
          }
          postFix504Total: httpRequestsAdaptiveGroups(
            limit: 1
            filter: { datetime_geq: $postFixStart, datetime_leq: $until, edgeResponseStatus: 504 }
          ) {
            count
          }
          postFix504EyeballTotal: httpRequestsAdaptiveGroups(
            limit: 1
            filter: { datetime_geq: $postFixStart, datetime_leq: $until, edgeResponseStatus: 504, requestSource: "eyeball" }
          ) {
            count
          }
          postFix504: httpRequestsAdaptiveGroups(
            limit: 50
            filter: { datetime_geq: $postFixStart, datetime_leq: $until, edgeResponseStatus: 504 }
            orderBy: [datetimeHour_DESC]
          ) {
            count
            dimensions { datetimeHour clientRequestPath requestSource userAgent }
          }
          topUserAgents: httpRequestsAdaptiveGroups(
            limit: 12
            filter: { datetime_geq: $since, datetime_leq: $until, edgeResponseStatus: 200 }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { userAgent }
          }
          topCountries: httpRequestsAdaptiveGroups(
            limit: 15
            filter: { datetime_geq: $since, datetime_leq: $until }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { clientCountryName }
          }
          esTotal: httpRequestsAdaptiveGroups(
            limit: 1
            filter: { datetime_geq: $since, datetime_leq: $until, clientCountryName: "ES", requestSource: "eyeball", edgeResponseStatus: 200 }
          ) {
            count
          }
          spainPaths: httpRequestsAdaptiveGroups(
            limit: 25
            filter: { datetime_geq: $since, datetime_leq: $until, clientCountryName: "ES", requestSource: "eyeball", edgeResponseStatus: 200 }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { clientRequestPath }
          }
          aiRetrievalBots: httpRequestsAdaptiveGroups(
            limit: 20
            filter: {
              datetime_geq: $since,
              datetime_leq: $until,
              requestSource: "eyeball",
              OR: [
                { userAgent_like: "%OAI-SearchBot%" },
                { userAgent_like: "%PerplexityBot%" },
                { userAgent_like: "%GPTBot%" },
                { userAgent_like: "%ClaudeBot%" },
                { userAgent_like: "%Googlebot%" },
                { userAgent_like: "%bingbot%" }
              ]
            }
            orderBy: [count_DESC]
          ) {
            count
            dimensions { userAgent edgeResponseStatus }
          }
        }
      }
    }
    """

    payload = {
        "query": q,
        "variables": {"zoneTag": zone_id, "since": since, "until": until, "postFixStart": post_fix_start}
    }

    res, status = make_request("https://api.cloudflare.com/client/v4/graphql", headers, payload, timeout=20)
    if status != 200 or not res.get("data"):
        print(f"❌ GraphQL Query Failed: {res.get('errors')}")
        return

    zone_data = res["data"]["viewer"]["zones"][0]

    # 1. Total & Status Code Distribution (All Edge vs. Eyeball-only)
    status_list = zone_data.get("statusCodes", [])
    eyeball_status_list = zone_data.get("eyeballStatusCodes", [])
    total_requests = sum(s["count"] for s in status_list)
    total_eyeball = sum(s["count"] for s in eyeball_status_list)
    eyeball_504 = sum(s["count"] for s in eyeball_status_list if s["dimensions"]["edgeResponseStatus"] == 504)

    print(f"\n========================================================")
    print(f"📊 CLOUDFLARE EDGE ANALYTICS — PAST {days} DAYS")
    print(f"========================================================")
    print(f"Total Edge Requests: {total_requests:,} | Eyeball Requests: {total_eyeball:,} | Eyeball 504s: {eyeball_504:,}")
    print("\n--- HTTP Status Code Breakdown (All Edge Sources) ---")
    for s in status_list:
        cnt = s["count"]
        pct = (cnt / total_requests * 100) if total_requests else 0
        st = s["dimensions"]["edgeResponseStatus"]
        label = "Clean Hits" if st == 200 else ("Redirects" if st in (301, 302) else ("Bot Scanners" if st == 404 else ("EarlyHintsCache" if st == 504 else "Other")))
        print(f"  HTTP {st}: {cnt:6,} ({pct:5.1f}%) [{label}]")

    # 2. Daily Traffic Volume (Chronological)
    daily_list = sorted(zone_data.get("daily", []), key=lambda x: x["dimensions"]["date"])
    print(f"\n--- Daily Edge Traffic Timeline ---")
    for d in daily_list:
        date_str = d["dimensions"]["date"]
        cnt = d["count"]
        bar = "█" * max(1, int(cnt / max(1, max(x["count"] for x in daily_list)) * 25))
        print(f"  {date_str}: {cnt:5,} reqs {bar}")

    # 3. Top Content Pages (Cleaned)
    paths_list = zone_data.get("top200Paths", [])
    ignored_exts = (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".webmanifest", "robots.txt")
    print(f"\n--- Top Content Pages (HTTP 200 OK) ---")
    rank = 1
    for p in paths_list:
        path = p["dimensions"]["clientRequestPath"]
        if not all_paths and any(path.endswith(ext) or path.startswith("/_astro/") for ext in ignored_exts):
            continue
        print(f"  #{rank:02d}: {p['count']:5,} reqs -> {path}")
        rank += 1
        if rank > 12:
            break

    # 4. Top 404 Bot Scanners
    p404_list = zone_data.get("top404Paths", [])
    if p404_list:
        print(f"\n--- Top 404 Probe Targets (Automated Scanners) ---")
        for p in p404_list[:6]:
            print(f"  {p['count']:4,} hits -> {p['dimensions']['clientRequestPath']}")

    # 5. AI Crawlers vs. Real Browsers
    ua_list = zone_data.get("topUserAgents", [])
    print(f"\n--- Top User-Agents (AI Crawlers & Browsers) ---")
    for u in ua_list[:8]:
        ua = u["dimensions"]["userAgent"]
        tag = "🤖 [AI/Search Bot]" if any(bot in ua for bot in ("OAI-SearchBot", "GPTBot", "bingbot", "Googlebot", "ClaudeBot", "PerplexityBot")) else "👤 [Browser]"
        print(f"  {u['count']:4,} reqs {tag} -> {ua[:75]}")

    # 5b. Dedicated AI Retrieval vs. Training Bots (Free-Plan Eyeball Filter)
    ai_bots = zone_data.get("aiRetrievalBots", [])
    print(f"\n--- AI Retrieval vs. Training Bots (requestSource: eyeball) ---")
    if not ai_bots:
        print("  No AI/search crawler hits recorded in this window.")
    else:
        known_bots = ("OAI-SearchBot", "PerplexityBot", "GPTBot", "ClaudeBot", "Googlebot-Image", "Googlebot", "bingbot")
        for b in ai_bots[:12]:
            ua = b["dimensions"]["userAgent"]
            st = b["dimensions"]["edgeResponseStatus"]
            matched_bot = next((name for name in known_bots if name in ua), ua[:24])
            if "OAI-SearchBot" in ua or "PerplexityBot" in ua:
                role = "🔎 [AI Search]"
            elif "GPTBot" in ua or "ClaudeBot" in ua:
                role = "🧠 [AI Train ]"
            else:
                role = "🌐 [Core Bot ]"
            warn = " ⚠️ BLOCKED!" if st in (403, 429) and ("OAI-SearchBot" in ua or "bingbot" in ua or "PerplexityBot" in ua) else ""
            print(f"  {b['count']:4,} reqs | HTTP {st} | {role} | {matched_bot:<16s} -> {ua[-55:] if len(ua) > 55 else ua}{warn}")
    print("  💡 Monitor AI referrals (chatgpt.com, perplexity.ai, copilot.microsoft.com) via scripts/check-ga4-analytics.py.")

    # 6. Top Countries & Unified Spain (ES) Eyeball Activity
    countries_list = zone_data.get("topCountries", [])
    print(f"\n--- Top Countries by Traffic ---")
    for c in countries_list[:8]:
        cname = c["dimensions"]["clientCountryName"] or "Unknown"
        print(f"  {cname:10s}: {c['count']:5,} requests")

    es_total_rows = zone_data.get("esTotal", [])
    sp_paths = zone_data.get("spainPaths", [])
    es_total = int(es_total_rows[0]["count"]) if es_total_rows else sum(int(r.get("count", 0)) for r in sp_paths)
    print(f"\n--- 🇪🇸 Spain (ES) Resident Eyeball Activity (HTTP 200) ---")
    print(f"Total Requests from Spain (ES): {es_total:,}")
    if sp_paths:
        print("Top Visited Pages from Spain:")
        shown = 0
        for sp in sp_paths:
            path = sp["dimensions"]["clientRequestPath"]
            if not all_paths and any(path.endswith(ext) or path.startswith("/_astro/") for ext in ignored_exts):
                continue
            print(f"  {sp['count']:4,} reqs -> {path}")
            shown += 1
            if shown >= 10:
                break

    # 7. Post-666d988 (Since 2026-11-19T00:00Z) 504 & '/null' 404 Diagnostics
    post_504 = zone_data.get("postFix504", [])
    post_504_total_rows = zone_data.get("postFix504Total", [])
    post_504_eyeball_rows = zone_data.get("postFix504EyeballTotal", [])
    total_post_504 = int(post_504_total_rows[0]["count"]) if post_504_total_rows else sum(int(r.get("count", 0)) for r in post_504)
    eyeball_post_504 = int(post_504_eyeball_rows[0]["count"]) if post_504_eyeball_rows else sum(int(r.get("count", 0)) for r in post_504 if r["dimensions"].get("requestSource") == "eyeball")
    print(f"\n--- Post-666d988 (Since 2026-11-19T00:00Z) HTTP 504 Check ---")
    print(f"Total Post-Fix 504s: {total_post_504:,} (Eyeball: {eyeball_post_504:,} | earlyHintsCache: {total_post_504 - eyeball_post_504:,})")
    for r in post_504[:8]:
        d = r["dimensions"]
        print(f"  {d['datetimeHour']} | {r['count']:3,}x | src={d.get('requestSource')} | ua={d.get('userAgent', '')[:24]} -> {d['clientRequestPath']}")

    null_rows = zone_data.get("null404s", [])
    total_null_404 = sum(int(r.get("count", 0)) for r in null_rows)
    print(f"\n--- Broken '/null' 404 Audit ({total_null_404:,} hits) ---")
    for r in null_rows[:10]:
        d = r["dimensions"]
        print(f"  {r['count']:3,}x {d['clientRequestPath']} | cc={d.get('clientCountryName')} | ua={d.get('userAgent', '')[:55]}")
    print(f"========================================================\n")


def main():
    parser = argparse.ArgumentParser(description="Cloudflare Edge & Traffic Analytics Monitor")
    parser.add_argument("--days", type=int, default=7, help="Number of days to inspect (default: 7)")
    parser.add_argument("--key", type=str, default=None, help="Cloudflare Global API Key")
    parser.add_argument("--email", type=str, default=None, help="Cloudflare Account Email")
    parser.add_argument("--token", type=str, default=None, help="Cloudflare API Token (Bearer)")
    parser.add_argument("--zone", type=str, default=DEFAULT_ZONE_ID, help="Cloudflare Zone Tag")
    parser.add_argument("--all-paths", action="store_true", help="Include static assets (.js, .css, images) in top paths")
    parser.add_argument("--verify-only", action="store_true", help="Verify credentials and exit")

    args = parser.parse_args()

    # Credential Resolution Order: CLI arg -> Environment Variable -> Default
    email = args.email or os.environ.get("CLOUDFLARE_EMAIL") or DEFAULT_EMAIL
    key = args.key or os.environ.get("CLOUDFLARE_API_KEY") or DEFAULT_KEY
    token = args.token or os.environ.get("CLOUDFLARE_API_TOKEN")

    # Step 1: Pre-Flight Verification
    headers, auth_type = verify_credentials(email, key, token)
    if not headers:
        sys.exit(1)

    if args.verify_only:
        print("Pre-flight verification passed. Exiting.")
        sys.exit(0)

    # Step 2: Fetch and render analytics
    fetch_zone_analytics(headers, args.zone, days=args.days, all_paths=args.all_paths)


if __name__ == "__main__":
    main()
