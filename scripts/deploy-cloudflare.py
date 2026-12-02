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
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

PROJECT_NAME = "firmarpdfcertificado"
EXPECTED_REPO_SLUG = "aj00100/firmarpdfcertificado"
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


def build_cf_headers(api_token: str, email: str, key: str) -> dict[str, str]:
    if api_token:
        return {
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "application/json",
            "User-Agent": "firmarpdfcertificado-deploy/1.0",
        }
    return {
        "X-Auth-Email": email,
        "X-Auth-Key": key,
        "Content-Type": "application/json",
        "User-Agent": "firmarpdfcertificado-deploy/1.0",
    }


def resolve_cf_account_id(api_token: str, email: str, key: str, zone_id: str) -> str:
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/zones/{zone_id}",
        headers=build_cf_headers(api_token, email, key),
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


def verify_slsa_via_github_api(repo_slug: str, manifest_sha: str, head_sha: str, ci_run_url: str) -> bool:
    api_url = f"https://api.github.com/repos/{repo_slug}/attestations/sha256:{manifest_sha}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "firmarpdfcertificado-deploy-gate/1.0",
    }
    gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN", "")
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    try:
        req = urllib.request.Request(api_url, headers=headers)
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        print(f"❌ GitHub Attestations REST API returned HTTP {e.code} for {repo_slug} sha256:{manifest_sha[:12]}...")
        return False
    except Exception as e:
        print(f"❌ GitHub Attestations REST API request failed: {e}")
        return False

    attestations = data.get("attestations") or []
    if not isinstance(attestations, list) or not attestations:
        print(f"❌ No SLSA attestations found via GitHub API for sha256:{manifest_sha[:12]}...")
        return False

    expected_repo_url = f"https://github.com/{repo_slug}"
    for entry in attestations:
        bundle = entry.get("bundle") or {}
        dsse = bundle.get("dsseEnvelope") or {}
        payload_b64 = dsse.get("payload", "")
        if not payload_b64 or not bundle.get("verificationMaterial") or not dsse.get("signatures"):
            continue
        try:
            stmt = json.loads(base64.b64decode(payload_b64).decode("utf-8"))
        except Exception:
            continue

        if stmt.get("predicateType") != "https://slsa.dev/provenance/v1":
            continue

        subjects = stmt.get("subject") or []
        subject_ok = any((s.get("digest") or {}).get("sha256") == manifest_sha for s in subjects)
        if not subject_ok:
            continue

        pred = stmt.get("predicate") or {}
        build_def = pred.get("buildDefinition") or {}
        wf = (build_def.get("externalParameters") or {}).get("workflow") or {}
        if (
            wf.get("ref") != "refs/heads/main"
            or wf.get("repository") != expected_repo_url
            or wf.get("path") != ".github/workflows/ci-build-and-attest.yml"
        ):
            continue

        deps = build_def.get("resolvedDependencies") or []
        commit_ok = any((d.get("digest") or {}).get("gitCommit") == head_sha for d in deps)
        if not commit_ok:
            continue

        inv_id = ((pred.get("runDetails") or {}).get("metadata") or {}).get("invocationId", "")
        if not inv_id or (ci_run_url and not inv_id.startswith(ci_run_url)):
            continue

        print(
            f"⚠️ GitHub Attestations REST API fallback verified SLSA v1 metadata only "
            f"(no local Sigstore cryptographic verification without 'gh'): "
            f"commit={head_sha[:7]} workflow={wf.get('path')} invocation={inv_id}"
        )
        return True

    print("❌ GitHub Attestations REST API returned records, but none matched SLSA v1 / refs/heads/main / commitSha.")
    return False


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
        dirty = subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=PROJECT_DIR, text=True
        ).strip()
        if dirty:
            print("❌ Refusing production deploy from dirty working tree. Commit or stash changes first.")
            sys.exit(1)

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
        repo_slug = EXPECTED_REPO_SLUG

        manifest_sha = sha256_file(MANIFEST_PATH)
        if gh_bin:
            attest_cmd = [gh_bin, "attestation", "verify", MANIFEST_PATH, "-R", repo_slug]
            if os.path.isfile(bundle_path):
                attest_cmd.extend(["--bundle", bundle_path])
            run_checked(attest_cmd, "GitHub SLSA attestation signature check")
        elif os.environ.get("REQUIRE_CRYPTO_SLSA") == "1":
            print(
                "❌ Refusing production deploy: REQUIRE_CRYPTO_SLSA=1 is set and 'gh' CLI is missing "
                "(local Sigstore cryptographic verification required)."
            )
            sys.exit(1)
        else:
            print(
                "⚠️ 'gh' CLI not found: falling back to GitHub Attestations REST API metadata verification only "
                "(no local Sigstore cryptographic verification; set REQUIRE_CRYPTO_SLSA=1 to fail closed)."
            )
            if not verify_slsa_via_github_api(repo_slug, manifest_sha, head_sha, manifest.get("ciRunUrl", "")):
                print("❌ Refusing production deploy: SLSA attestation verification failed.")
                sys.exit(1)

    # Reject unexpected files in dist/_astro/ and forbid dist/functions/
    if os.path.exists(os.path.join(DIST_DIR, "functions")):
        print("❌ Refusing deploy: unexpected dist/functions/ directory detected.")
        sys.exit(1)
    for forbidden_name in ("_worker.js", "_routes.json", "sw.js", "service-worker.js"):
        if os.path.exists(os.path.join(DIST_DIR, forbidden_name)):
            print(f"❌ Refusing deploy: unexpected forbidden artifact dist/{forbidden_name} detected.")
            sys.exit(1)
    root_js = [f for f in os.listdir(DIST_DIR) if f.endswith((".js", ".mjs"))]
    if root_js:
        print(f"❌ Refusing deploy: unexpected root JS files in dist/: {sorted(root_js)}")
        sys.exit(1)

    # Verify all manifest SHA-256 digests against dist/ bytes on disk
    bundle_digests = manifest.get("bundleDigests", {})
    if "_headers" not in bundle_digests:
        print("❌ Manifest missing _headers digest.")
        sys.exit(1)

    astro_dir = os.path.join(DIST_DIR, "_astro")
    if os.path.isdir(astro_dir):
        expected_astro = {k for k in bundle_digests if k.startswith("/_astro/")}
        actual_astro = {f"/_astro/{f}" for f in os.listdir(astro_dir)}
        extra_astro = actual_astro - expected_astro
        if extra_astro:
            print(f"❌ Refusing deploy: unexpected unlisted files in dist/_astro/: {sorted(extra_astro)}")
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

    creds = {}
    if os.path.exists(CF_CREDS_FILE):
        with open(CF_CREDS_FILE, "r", encoding="utf-8") as f:
            creds = json.load(f)

    api_token = os.environ.get("CLOUDFLARE_API_TOKEN") or creds.get("api_token", "")
    email = os.environ.get("CLOUDFLARE_EMAIL") or creds.get("email", "")
    key = os.environ.get("CLOUDFLARE_API_KEY") or creds.get("api_key", "")
    zone_id = os.environ.get("CLOUDFLARE_ZONE_ID") or creds.get("zone_id", "")

    if not zone_id or (not api_token and (not email or not key)):
        print("❌ Error: Missing zone_id or Cloudflare auth (CLOUDFLARE_API_TOKEN or email+api_key).")
        sys.exit(1)

    account_id = os.environ.get("CLOUDFLARE_ACCOUNT_ID") or creds.get("account_id", "")
    if not account_id:
        account_id = resolve_cf_account_id(api_token, email, key, zone_id)
    if not account_id:
        print("❌ Error: Unable to resolve CLOUDFLARE_ACCOUNT_ID from credentials or Cloudflare API.")
        sys.exit(1)

    wrangler_bin = resolve_wrangler_bin()
    auth_mode = "API Token (Bearer)" if api_token else "Email + API Key"
    print(f"🚀 Deploying verified dist/ to Cloudflare Pages (--branch={args.branch}, {auth_mode}) via Wrangler...")
    env = os.environ.copy()
    env["CLOUDFLARE_ACCOUNT_ID"] = account_id
    if api_token:
        env["CLOUDFLARE_API_TOKEN"] = api_token
        env.pop("CLOUDFLARE_API_KEY", None)
        env.pop("CLOUDFLARE_EMAIL", None)
    else:
        env["CLOUDFLARE_API_KEY"] = key
        env["CLOUDFLARE_EMAIL"] = email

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
        headers = build_cf_headers(api_token, email, key)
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
