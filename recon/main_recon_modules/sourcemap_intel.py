"""
Recon Module - Source-Map Discovery + Analysis

A JavaScript source map (`*.js.map`) often ships the ORIGINAL, pre-minification source in
its `sourcesContent`, plus the original file tree in `sources`. That is a goldmine: hidden
routes, internal API endpoints, feature flags, dev-only components, and hardcoded secrets
that the minified bundle hides.

The candidate-URL builder, source-map parser, and analysers are pure/deterministic; the
runner adds a read-only fetch of the target's served bundles + their `.map` files.
Findings stay truth-first (secrets/flags are LEADS until a human verifies them). Ported
into the RedAmon recon pipeline from the eBruno-Sec/MISC "apolaki" agent
(agent/sourcemap_tool.py); apolaki's `codereview` dependency was replaced with the
self-contained secret scanner from github_recon plus a local endpoint extractor.
"""

import re
import json
import argparse
from typing import Optional
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urljoin

OUTPUT_DIR = Path(__file__).parent / "output"

# `//# sourceMappingURL=main.js.map` (or the older //@) at the end of a bundle.
_SM_URL = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")
# Feature-flag shaped identifiers in reconstructed source.
_FLAG = re.compile(
    r"""(?xi)
    (?:feature[_-]?flags?|isEnabled|isFeatureEnabled|toggles?|launchdarkly|
       unleash|split[_-]?io|process\.env\.(?:FEATURE|FLAG|ENABLE)_[A-Z0-9_]+)
    """)
# Client-side route tables (Angular/React/Vue routers list paths as string literals).
_ROUTE = re.compile(r"""['"`](/[A-Za-z0-9_\-/:]{1,60})['"`]\s*[,:]?\s*(?:component|element|loadChildren|redirectTo|name)""")
# Endpoint-ish strings in reconstructed source (relative API paths + absolute URLs).
_ENDPOINT = re.compile(r"""['"`]((?:https?:)?/(?:api|rest|graphql|v\d|internal|admin|auth)[A-Za-z0-9_\-/.:]{0,80})['"`]""", re.I)


def candidate_map_urls(js_url: str, body: str = "") -> list:
    """Map URLs to try for a JS bundle: an explicit sourceMappingURL comment (resolved
    against the bundle) first, then the conventional `<bundle>.map`."""
    out, seen = [], set()

    def add(u):
        if u and u not in seen:
            seen.add(u)
            out.append(u)

    m = _SM_URL.search(body or "")
    if m:
        ref = m.group(1).strip()
        if ref.startswith(("http://", "https://")):
            add(ref)
        elif ref.startswith("//"):
            add((js_url.split(":", 1)[0] or "https") + ":" + ref)
        elif ref.startswith("/"):
            mm = re.match(r"(https?://[^/]+)", js_url or "")
            if mm:
                add(mm.group(1) + ref)
        elif not ref.startswith("data:"):
            add(re.sub(r"/[^/]*$", "/" + ref, js_url))
    add((js_url or "") + ".map")
    return out


def parse(text: str) -> dict:
    """Parse a source-map JSON blob into {'sources': [...paths], 'content': str}.
    Returns empty on anything that is not a valid source map."""
    try:
        d = json.loads(text)
    except Exception:
        return {"sources": [], "content": ""}
    if not isinstance(d, dict) or "version" not in d or "mappings" not in d:
        return {"sources": [], "content": ""}
    sources = [s for s in (d.get("sources") or []) if isinstance(s, str)]
    contents = [c for c in (d.get("sourcesContent") or []) if isinstance(c, str)]
    return {"sources": sources, "content": "\n".join(contents)}


def _own_sources(sources: list) -> list:
    """The application's OWN source files — drop third-party/framework noise."""
    out = []
    for s in sources or []:
        low = s.lower()
        if "node_modules" in low or "/vendor/" in low or "/bower_components/" in low:
            continue
        out.append(s)
    return out


def _scan_secrets(content: str) -> list:
    """Redacted secret leads in reconstructed source (reuses the github_recon scanner)."""
    try:
        from recon.main_recon_modules.github_recon import scan_secrets
        return scan_secrets(content or "")
    except Exception:
        return []


def analyze(sm: dict) -> dict:
    """Mine a parsed source map. Returns
    {'sources','routes','feature_flags','endpoints','secrets'}."""
    content = sm.get("content") or ""
    own = _own_sources(sm.get("sources") or [])
    routes = sorted({m.group(1) for m in _ROUTE.finditer(content)})
    flags = sorted({m.group(0) for m in _FLAG.finditer(content)})
    endpoints = sorted({m.group(1) for m in _ENDPOINT.finditer(content)})
    secrets = _scan_secrets(content) if content else []
    return {
        "sources": own[:200],
        "routes": routes[:100],
        "feature_flags": flags[:60],
        "endpoints": endpoints[:200],
        "secrets": secrets[:40],
    }


# ── read-only fetch + orchestration (runner) ─────────────────────
def _clean_target_url(target: str) -> str:
    t = (target or "").strip()
    if not re.match(r"^\w+://", t):
        t = "https://" + t
    return t


def _fetch(url: str, timeout: int = 15) -> str:
    try:
        import requests
    except Exception:
        return ""
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True, verify=False,
                         headers={"User-Agent": "RedAmon-SourceMap/1.0"})
        if r.status_code != 200:
            return ""
        return r.text or ""
    except Exception:
        return ""


def _discover_js_urls(target_url: str, limit: int = 40) -> list:
    html = _fetch(target_url)
    if not html:
        return []
    out, seen = [], set()
    for src in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I):
        u = urljoin(target_url, src)
        p = urlparse(u)
        if p.scheme in ("http", "https") and u.endswith((".js",)) and u not in seen:
            seen.add(u)
            out.append(u)
        if len(out) >= limit:
            break
    return out


def run_sourcemap_intel(target: str, js_urls: Optional[list] = None, save_output: bool = True,
                        settings: Optional[dict] = None) -> dict:
    """
    Discover and analyse source maps for the target's served JS bundles.

    Args:
        target: Domain / URL / host.
        js_urls: Explicit bundle URLs. If None, discovered from the target's served HTML.
        save_output: Write JSON report to the output folder.
        settings: Settings dict from project_settings.get_settings() (optional).
    """
    if settings:
        try:
            from recon.helpers import print_effective_settings
            print_effective_settings("SourceMap", settings, keys=[],
                                     extra_lines=["Mode: read-only source-map recovery (leads, not confirmed vulns)"])
        except Exception:
            pass

    target_url = _clean_target_url(target)
    host = urlparse(target_url).netloc
    urls = list(js_urls) if js_urls else _discover_js_urls(target_url)

    maps_found = []
    agg = {"sources": set(), "routes": set(), "feature_flags": set(), "endpoints": set(), "secrets": []}

    for js_url in urls:
        body = _fetch(js_url)
        for map_url in candidate_map_urls(js_url, body):
            raw = _fetch(map_url)
            if not raw:
                continue
            sm = parse(raw)
            if not (sm["sources"] or sm["content"]):
                continue
            a = analyze(sm)
            maps_found.append({"bundle": js_url, "map": map_url,
                               "source_count": len(a["sources"]),
                               "routes": a["routes"], "feature_flags": a["feature_flags"],
                               "endpoints": a["endpoints"], "secrets": a["secrets"]})
            agg["sources"].update(a["sources"])
            agg["routes"].update(a["routes"])
            agg["feature_flags"].update(a["feature_flags"])
            agg["endpoints"].update(a["endpoints"])
            agg["secrets"].extend(a["secrets"])
            break  # one valid map per bundle is enough

    result = {
        "metadata": {
            "scan_type": "sourcemap_intel",
            "scan_timestamp": datetime.now().isoformat(),
            "target_domain": host,
            "bundles_analyzed": len(urls),
            "maps_recovered": len(maps_found),
        },
        "sourcemap_intel": {
            "maps": maps_found,
            "recovered_sources": sorted(agg["sources"])[:400],
            "routes": sorted(agg["routes"])[:200],
            "feature_flags": sorted(agg["feature_flags"])[:100],
            "endpoints": sorted(agg["endpoints"])[:300],
            "secret_leads": agg["secrets"][:60],
        },
    }

    print(f"[✓][SourceMap] {host}: {len(urls)} bundles, {len(maps_found)} source map(s) recovered")
    if maps_found:
        print(f"    routes={len(result['sourcemap_intel']['routes'])} "
              f"endpoints={len(result['sourcemap_intel']['endpoints'])} "
              f"flags={len(result['sourcemap_intel']['feature_flags'])} "
              f"secret_leads={len(result['sourcemap_intel']['secret_leads'])}")

    if save_output and host:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        filepath = OUTPUT_DIR / f"sourcemap_intel_{host}.json"
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"[✓][SourceMap] Report saved to: {filepath}")

    return result


def main():
    parser = argparse.ArgumentParser(description="Source-map discovery + analysis for served JS bundles.")
    parser.add_argument("target", help="Domain / URL / host (e.g. example.com)")
    parser.add_argument("--js-url", action="append", dest="js_urls", default=None,
                        help="Explicit bundle URL (repeatable); else discovered from the target")
    parser.add_argument("--no-save", action="store_true", help="Do not write a JSON report")
    args = parser.parse_args()
    run_sourcemap_intel(args.target, js_urls=args.js_urls, save_output=not args.no_save)


if __name__ == "__main__":
    main()
