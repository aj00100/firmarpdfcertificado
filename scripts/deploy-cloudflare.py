#!/usr/bin/env python3
"""
Automated Cloudflare Pages Deployment & Edge Cache Purge script for firmarpdfcertificado.com.

Enforces the Mandatory Pre-Deploy Verification Gate before uploading:
1. Requires a GitHub Actions CI-attested build (runtime-manifest.json ciBuilt=true) matching main HEAD
   when deploying to production (--branch=main).
2. Verifies every SHA-256 digest in dist/.well-known/runtime-manifest.json (_headers, /_astro/*, 14 routes).
3. Runs check-dist-hygiene.cjs and test-security-runtime.cjs (1:1 enforced strict CSP hashes).
4. Deploys dist/ via Wrangler and purges Cloudflare edge cache for production main deploys.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.request

PROJECT_NAME = "firmarpdfcertificado"
PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKSPACE_PARENT = os.path.dirname(PROJECT_DIR)
MICRO_TOOLS_DIR = os.environ.get("MICRO_TOOLS_DIR", os.path.join(WORKSPACE_PARENT, "micro-tools"))
CF_CREDS_FILE = os.environ.get(
    "CF_CREDS_FILE", os.path.join(MICRO_TOOLS_DIR, ".cloudflare_credentials.json")
)
DIST_DIR = os.path.join(PROJECT_DIR, "dist")
MANIFEST_PATH = os.path.join(DIST_DIR, ".well-known", "runtime-manifest.json")


def resolve_wrangler_bin() -> str:
    env_bin = os.environ.get("WRANGLER_BIN")
    if env_bin and os.path.isfile(env_bin):
        return env_bin
    local_bin = os.path.join(PROJECT_DIR, "node_modules", ".bin", "wrangler")
    if os.path.isfile(local_bin):
        return local_bin
    sibling_bin = os.path.join(WORKSPACE_PARENT, "pdfandimg", "node_modules", ".bin", "wrangler")
    if os.path.isfile(sibling_bin):
        return sibling_bin
    return shutil.which("wrangler") or "wrangler"


def resolve_cf_account_id(email: str, key: str, zone_id: str) -> str:
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/zones/{zone_id}",
        headers={"X-Auth-Email": email, "X-Auth-Key": key, "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        acct = data.get("result", {}).get("account", {}).get("id", "")
        if acct:
            return acct
    return ""


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def run_checked(cmd: list[str], label: str) -> None:
    print(f"🔎 Running {label}...")
    res = subprocess.run(cmd, cwd=PROJECT_DIR)
    if res.returncode != 0:
        print(f"❌ Pre-deploy gate failed at {label} (exit {res.returncode}). Aborting deploy.")
        sys.exit(res.returncode)


def verify_predeploy_gate(branch: str, allow_local_preview: bool) -> None:
    if branch == "main" and allow_local_preview:
        print("❌ --allow-local-preview cannot be used on production branch 'main'.")
        sys.exit(1)

    if not os.path.isdir(DIST_DIR) or not os.path.isfile(MANIFEST_PATH):
        print(f"❌ Missing {MANIFEST_PATH}. Build via GitHub Actions CI before deploying.")
        sys.exit(1)

    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    if branch == "main":
        head_branch = subprocess.check_output(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=PROJECT_DIR, text=True
        ).strip()
        head_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=PROJECT_DIR, text=True
        ).strip()
        if head_branch != "main":
            print(f"❌ Refusing production deploy from branch '{head_branch}'. Checkout 'main' first.")
            sys.exit(1)
        if manifest.get("ciBuilt") is not True or not manifest.get("ciRunUrl"):
            print("❌ Refusing production deploy: dist/.well-known/runtime-manifest.json does not come from GitHub Actions CI (ciBuilt != true).")
            print("   Push a PR -> pass GitHub Actions CI -> merge to main -> download CI-attested dist/ artifact first.")
            sys.exit(1)
        if manifest.get("commitSha") != head_sha:
            print(
                f"❌ Refusing production deploy: manifest commitSha ({manifest.get('commitSha')}) "
                f"does not match local main HEAD ({head_sha})."
            )
            sys.exit(1)
        print(f"✅ GitHub Actions CI provenance verified: commit={head_sha[:7]} ciRunUrl={manifest['ciRunUrl']}")

        gh_bin = shutil.which("gh")
        bundle_path = os.environ.get(
            "SLSA_BUNDLE_PATH", os.path.join(DIST_DIR, ".well-known", "runtime-manifest.sigstore.json")
        )
        repo_slug = os.environ.get("GITHUB_REPOSITORY", "")
        if not repo_slug and isinstance(manifest.get("ciRunUrl"), str):
            parts = manifest["ciRunUrl"].split("github.com/")[-1].split("/")
            if len(parts) >= 2:
                repo_slug = f"{parts[0]}/{parts[1]}"
        if gh_bin and repo_slug:
            attest_cmd = [gh_bin, "attestation", "verify", MANIFEST_PATH, "-R", repo_slug]
            if os.path.isfile(bundle_path):
                attest_cmd.extend(["--bundle", bundle_path])
            run_checked(attest_cmd, "GitHub SLSA attestation signature check")
        elif os.environ.get("REQUIRE_SLSA_CLI") == "1":
            print("❌ REQUIRE_SLSA_CLI=1 set, but 'gh' CLI or GitHub repo slug is unavailable.")
            sys.exit(1)
        else:
            print("⚠️ GitHub CLI (gh) not found; skipping offline SLSA signature check (manifest SHA-256 & git HEAD verified).")

    # Verify all manifest SHA-256 digests against dist/ bytes on disk
    bundle_digests = manifest.get("bundleDigests", {})
    if "_headers" not in bundle_digests:
        print("❌ Manifest missing _headers digest.")
        sys.exit(1)
    for asset_rel, info in bundle_digests.items():
        disk_path = os.path.join(DIST_DIR, asset_rel.lstrip("/"))
        if not os.path.isfile(disk_path):
            print(f"❌ Manifest asset missing from dist/: {asset_rel}")
            sys.exit(1)
        actual_sha = sha256_file(disk_path)
        if actual_sha != info.get("sha256"):
            print(f"❌ SHA-256 digest mismatch for {asset_rel}: {actual_sha} != {info.get('sha256')}")
            sys.exit(1)

    for route_entry in manifest.get("protectedToolRoutes", []):
        route = route_entry["route"].strip("/")
        html_path = os.path.join(DIST_DIR, route, "index.html") if route else os.path.join(DIST_DIR, "index.html")
        if not os.path.isfile(html_path):
            print(f"❌ Protected route missing from dist/: {route_entry['route']}")
            sys.exit(1)
        actual_sha = sha256_file(html_path)
        if actual_sha != route_entry.get("htmlSha256"):
            print(f"❌ HTML SHA-256 mismatch for {route_entry['route']}: {actual_sha} != {route_entry.get('htmlSha256')}")
            sys.exit(1)
    print(f"✅ Verified {len(bundle_digests)} asset digests and {len(manifest.get('protectedToolRoutes', []))} route HTML digests.")

    run_checked(["node", "scripts/check-dist-hygiene.cjs"], "dist/ hygiene check")
    run_checked(["node", "scripts/test-security-runtime.cjs"], "CSP hash & runtime security suite")


def main():
    parser = argparse.ArgumentParser(description="Pre-verified Cloudflare Pages deploy for firmarpdfcertificado.com")
    parser.add_argument("--branch", default="main", help="Cloudflare Pages target branch (default: main)")
    parser.add_argument("--allow-local-preview", action="store_true", help="Allow non-CI build ONLY on non-main preview branches")
    parser.add_argument("--verify-only", action="store_true", help="Run pre-deploy gate checks without deploying")
    args = parser.parse_args()

    verify_predeploy_gate(args.branch, args.allow_local_preview)
    if args.verify_only:
        print("✅ --verify-only completed cleanly.")
        return

    if not os.path.exists(CF_CREDS_FILE):
        print(f"❌ Error: Credentials file {CF_CREDS_FILE} not found.")
        sys.exit(1)

    with open(CF_CREDS_FILE, "r", encoding="utf-8") as f:
        creds = json.load(f)

    email = creds.get("email", os.environ.get("CLOUDFLARE_EMAIL", ""))
    key = creds.get("api_key", os.environ.get("CLOUDFLARE_API_KEY", ""))
    zone_id = creds.get("zone_id") or os.environ.get("CLOUDFLARE_ZONE_ID", "")

    if not email or not key or not zone_id:
        print("❌ Error: Missing email, api_key, or zone_id in Cloudflare credentials/env.")
        sys.exit(1)

    account_id = creds.get("account_id") or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")
    if not account_id:
        account_id = resolve_cf_account_id(email, key, zone_id)
    if not account_id:
        print("❌ Error: Unable to resolve CLOUDFLARE_ACCOUNT_ID from credentials or Cloudflare API.")
        sys.exit(1)

    wrangler_bin = resolve_wrangler_bin()
    print(f"🚀 Deploying verified dist/ to Cloudflare Pages (--branch={args.branch}) via Wrangler...")
    env = os.environ.copy()
    env.update({
        "CLOUDFLARE_API_KEY": key,
        "CLOUDFLARE_EMAIL": email,
        "CLOUDFLARE_ACCOUNT_ID": account_id,
    })

    cmd = [
        wrangler_bin,
        "pages", "deploy", DIST_DIR,
        f"--project-name={PROJECT_NAME}",
        f"--branch={args.branch}",
    ]

    res = subprocess.run(cmd, cwd=PROJECT_DIR, env=env)
    if res.returncode != 0:
        print(f"❌ Deployment failed with exit code {res.returncode}")
        sys.exit(res.returncode)

    if args.branch == "main":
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
            with urllib.request.urlopen(req, timeout=30) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
                if resp_data.get("success"):
                    print("✅ Edge cache purged successfully across all Cloudflare PoPs!")
                else:
                    print("⚠️ Cache purge warning:", resp_data.get("errors"))
        except Exception as e:
            print(f"⚠️ Cache purge encountered error: {e}")

    print("\n🎉 Deployment and verification complete!")

if __name__ == "__main__":
    main()
