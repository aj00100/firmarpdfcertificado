#!/usr/bin/env python3
"""
Automated Cloudflare Pages Deployment & Edge Cache Purge script for firmarpdfcertificado.com
Reads credentials from /data/data/com.termux/files/home/micro-tools/.cloudflare_credentials.json
and deploys dist/ using the local wrangler binary from pdfandimg.
"""

import os
import sys
import json
import subprocess
import urllib.request

CF_CREDS_FILE = "/data/data/com.termux/files/home/micro-tools/.cloudflare_credentials.json"
WRANGLER_BIN = "/data/data/com.termux/files/home/pdfandimg/node_modules/.bin/wrangler"
ACCOUNT_ID = "d04ccc99aaf0e474e1fd1203d22ec1d6"
PROJECT_NAME = "firmarpdfcertificado"
PROJECT_DIR = "/data/data/com.termux/files/home/firmarpdfcertificado"
DIST_DIR = os.path.join(PROJECT_DIR, "dist")

def main():
    if not os.path.exists(CF_CREDS_FILE):
        print(f"❌ Error: Credentials file {CF_CREDS_FILE} not found.")
        sys.exit(1)

    with open(CF_CREDS_FILE, "r", encoding="utf-8") as f:
        creds = json.load(f)

    email = creds.get("email", "")
    key = creds.get("api_key", "")
    zone_id = creds.get("zone_id", "9ae01356cb36f15cd5f0135f6acc4af1")

    if not email or not key:
        print("❌ Error: Missing email or api_key in credentials file.")
        sys.exit(1)

    print("🚀 Deploying dist/ to Cloudflare Pages via Wrangler...")
    env = os.environ.copy()
    env.update({
        "CLOUDFLARE_API_KEY": key,
        "CLOUDFLARE_EMAIL": email,
        "CLOUDFLARE_ACCOUNT_ID": ACCOUNT_ID,
    })

    cmd = [
        WRANGLER_BIN,
        "pages", "deploy", DIST_DIR,
        f"--project-name={PROJECT_NAME}",
        "--branch=main"
    ]

    res = subprocess.run(cmd, cwd=PROJECT_DIR, env=env)
    if res.returncode != 0:
        print(f"❌ Deployment failed with exit code {res.returncode}")
        sys.exit(res.returncode)

    print("\n🧹 Purging Cloudflare Edge Cache...")
    headers = {
        "X-Auth-Email": email,
        "X-Auth-Key": key,
        "Content-Type": "application/json"
    }
    data = json.dumps({"purge_everything": True}).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/purge_cache",
        data=data,
        headers=headers
    )
    try:
        with urllib.request.urlopen(req) as resp:
            resp_data = json.loads(resp.read().decode("utf-8"))
            if resp_data.get("success"):
                print("✅ Edge cache purged successfully across all Cloudflare PoPs!")
            else:
                print("⚠️ Cache purge warning:", resp_data.get("errors"))
    except Exception as e:
        print(f"⚠️ Cache purge encountered error: {e}")

    print("\n🎉 Deployment and cache purge complete!")

if __name__ == "__main__":
    main()
