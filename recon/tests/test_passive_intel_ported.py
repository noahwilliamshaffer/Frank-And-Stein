"""
Unit tests for the passive-intelligence recon modules ported from eBruno-Sec/MISC
(apolaki): dorks, cloud_intel, dns_intel, github_recon.

Only the pure/deterministic logic is tested here (query building, record parsing,
fingerprint matching, secret detection + redaction, hit classification). The network
paths (DoH fetch, HTTP probe, GitHub code-search) are thin wrappers exercised at
integration time and deliberately not hit from unit tests.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import json

from recon.main_recon_modules import dorks, cloud_intel, dns_intel, github_recon
from recon.main_recon_modules import dependency_intel, sourcemap_intel, exposure_scan, cloud_iam
from recon.main_recon_modules import fingerprint_scan, playbook
from recon.main_recon_modules import playbook_engine
from recon.main_recon_modules import scope_engine


# ── dorks ────────────────────────────────────────────────────────
def test_dorks_clean_host_strips_scheme_path_port_wildcard():
    assert dorks._clean_host("https://Sub.Example.com:8443/a/b") == "sub.example.com"
    assert dorks._clean_host("*.example.com") == "example.com"


def test_dorks_generate_scopes_every_query_to_target():
    d = dorks.generate("example.com")
    assert d["target"] == "example.com"
    assert d["flat"], "expected generated queries"
    # every query is scoped with site: to the authorized target (defence in depth)
    assert all(("site:" in q and "example.com" in q) for q in d["flat"])


def test_dorks_rejects_non_host_input():
    d = dorks.generate("this is not a host")
    assert d["groups"] == [] and d["flat"] == []


def test_dorks_markdown_contains_target_and_passive_note():
    md = dorks.as_markdown("example.com")
    assert "example.com" in md and "does not auto-scrape" in md


# ── cloud_intel ──────────────────────────────────────────────────
def test_cloud_provider_from_headers_beats_cname():
    # a Cloudflare header wins even if the CNAME looks like AWS
    prov = cloud_intel.fingerprint_provider({"CF-RAY": "x"}, cname="d.cloudfront.net")
    assert prov == "cloudflare"


def test_cloud_provider_from_cname_when_no_headers():
    assert cloud_intel.fingerprint_provider(cname="foo.azurewebsites.net") == "azure"
    assert cloud_intel.fingerprint_provider(cname="app.run.app") == "gcp"
    assert cloud_intel.fingerprint_provider() == "unknown"


def test_cloud_storage_bucket_shapes():
    assert cloud_intel.storage_bucket("https://b.s3.amazonaws.com/k") == "b.s3.amazonaws.com"
    assert cloud_intel.storage_bucket("acct.blob.core.windows.net") == "acct.blob.core.windows.net"
    assert cloud_intel.storage_bucket("https://example.com/") is None


def test_cloud_analyze_is_cloud_when_bucket_even_if_provider_unknown():
    v = cloud_intel.analyze(url="https://b.s3.amazonaws.com/k")
    assert v["is_cloud"] and v["storage_bucket"] == "b.s3.amazonaws.com"


def test_cloud_storage_exposure_oracle():
    assert cloud_intel.storage_exposure(200, "<ListBucketResult>...</ListBucketResult>")[0] is True
    assert cloud_intel.storage_exposure(403, "<ListBucketResult>")[0] is False
    assert cloud_intel.storage_exposure(200, "just a normal page")[0] is False


# ── dns_intel ────────────────────────────────────────────────────
def test_dns_parse_spf_and_dmarc():
    assert dns_intel.parse_spf(['"v=spf1 include:_spf.google.com ~all"']).startswith("v=spf1")
    assert dns_intel.parse_dmarc(['"v=DMARC1; p=reject"']).lower().startswith("v=dmarc1")
    assert dns_intel.parse_spf(['"nope"']) == ""


def test_dns_vendor_fingerprints_from_txt():
    vendors = dns_intel.vendors_from_txt([
        "okta-verification=abc", "stripe-verification=xyz", "unrelated=1",
    ])
    assert "Okta" in vendors and "Stripe" in vendors


def test_dns_match_takeover_needs_provider_cname_and_signature():
    hit = dns_intel.match_takeover(
        "x.example.com", "foo.github.io", 200, "There isn't a GitHub Pages site here")
    assert hit and hit["service"] == "GitHub Pages" and hit["severity"] == "CRITICAL"
    # matching CNAME but a 404 with no body signature -> flagged HIGH for manual check
    hit404 = dns_intel.match_takeover("x.example.com", "foo.github.io", 404, "")
    assert hit404 and hit404["severity"] == "HIGH"
    # no provider CNAME -> no takeover candidate
    assert dns_intel.match_takeover("x.example.com", "example.com", 404, "") is None


def test_dns_is_junk_host_conservative():
    assert dns_intel.is_junk_host("hostmaster.example.com") is True
    assert dns_intel.is_junk_host("a.a.example.com") is True   # repeated consecutive label
    assert dns_intel.is_junk_host("www.example.com") is False
    assert dns_intel.is_junk_host("api.example.com") is False


def test_dns_parse_cymru_records():
    asn = dns_intel.parse_cymru_asn("15169 | 8.8.8.0/24 | US | arin | 2000-03-30")
    assert asn["asn"] == "15169" and asn["prefix"] == "8.8.8.0/24" and asn["country"] == "US"
    assert dns_intel.parse_cymru_asname("15169 | US | arin | 2000-03-30 | GOOGLE, US") == "GOOGLE, US"


# ── github_recon ─────────────────────────────────────────────────
def test_github_build_dorks_dedupes_and_pairs_secrets():
    ds = github_recon.build_dorks("example.com", "exampleorg")
    assert any("filename:.env" in q for q in ds)
    assert any("aws_access_key_id" in q for q in ds)
    assert len(ds) == len(set(ds))  # deduped


def test_github_scan_secrets_detects_and_redacts():
    hits = github_recon.scan_secrets("aws_access_key_id = AKIAIOSFODNN7EXAMPLE")
    assert any(h["type"] == "AWS Access Key ID" for h in hits)
    g = github_recon.scan_secrets("key: AIzaSyD1234567890abcdefghijklmnopqrstuv")
    assert g and "..." in g[0]["match"]          # redacted, not the raw value
    assert "AIzaSyD1234567890abcdefghijklmnopqrstuv" not in g[0]["match"]


def test_github_parse_code_search():
    data = {"items": [{
        "repository": {"full_name": "acme/app"},
        "path": ".env", "html_url": "https://github.com/acme/app/blob/x/.env",
        "text_matches": [{"fragment": "token = AKIAIOSFODNN7EXAMPLE"}],
    }]}
    items = github_recon.parse_code_search(data)
    assert items[0]["repo"] == "acme/app" and items[0]["fragments"]


def test_github_classify_secret_vs_lead_vs_none():
    secret_item = {"repo": "a/b", "path": ".env", "url": "http://x",
                   "fragments": ["token = AKIAIOSFODNN7EXAMPLE"]}
    f = github_recon.classify_hit(secret_item, "example.com", '"example.com" filename:.env')
    assert f and "secret-leak" in f["tags"]

    lead_item = {"repo": "a/b", "path": "config.yml", "url": "", "fragments": ["nothing sensitive"]}
    lead = github_recon.classify_hit(lead_item, "example.com", '"example.com" filename:config')
    assert lead and lead["tags"] == ["github-recon"]

    plain = {"repo": "a/b", "path": "README.md", "url": "", "fragments": ["we use example.com"]}
    assert github_recon.classify_hit(plain, "example.com", '"example.com" password') is None


# ── dependency_intel (SCA) ───────────────────────────────────────
def test_dep_fingerprint_url_cdn_and_filename():
    c = dependency_intel.fingerprint_url("https://cdn/ajax/libs/jquery/3.3.1/jquery.min.js")
    assert c and c[0]["name"] == "jquery" and c[0]["version"] == "3.3.1"
    assert c[0]["confidence"] == dependency_intel.HIGH
    # odd separators like PortSwigger's angular_1-7-7.js
    a = dependency_intel.fingerprint_url("https://x/angular_1-7-7.js")
    assert a and a[0]["name"] == "angular" and a[0]["version"] == "1.7.7"


def test_dep_content_banner_is_confirmed():
    c = dependency_intel.fingerprint_js_content("/*! jQuery JavaScript Library v3.3.1 */", location="u")
    assert c and c[0]["confidence"] == dependency_intel.CONFIRMED and c[0]["version"] == "3.3.1"


def test_dep_cve_guardrail_needs_exact_version():
    # exact + cve-eligible -> vuln
    comp = dependency_intel.make_component("jquery", "3.3.1", "cdn-path", dependency_intel.HIGH)
    vulns = dependency_intel.assess_component(comp)
    assert any("CVE-2019-11358" in v["ids"] for v in vulns)
    # no version, LOW confidence -> NEVER cve-eligible (Yggdrasil guardrail)
    bare = dependency_intel.make_component("jquery", "", "guess", dependency_intel.LOW)
    assert dependency_intel.assess_component(bare) == []


def test_dep_finding_capped_at_medium():
    comp = dependency_intel.make_component("lodash", "4.17.10", "cdn-path", dependency_intel.HIGH)
    vulns = dependency_intel.assess_component(comp)          # lodash rule is "high"
    f = dependency_intel.vulnerable_component_finding(comp, vulns)
    assert f["severity"] == "medium"   # presence != reachability, so capped
    assert "sca" in f["tags"] and f["confidence"] == dependency_intel.CONFIRMED


def test_dep_gadget_library_detected():
    g = dependency_intel.gadget_findings("https://x/jquery.deparam.min.js")
    assert g and "prototype-pollution" in g[0]["tags"]


# ── sourcemap_intel ──────────────────────────────────────────────
def test_sourcemap_candidate_urls_prefers_explicit_comment():
    urls = sourcemap_intel.candidate_map_urls("https://x/app.min.js",
                                              "//# sourceMappingURL=app.min.js.map")
    assert urls[0] == "https://x/app.min.js.map"
    # always falls back to <bundle>.map
    assert "https://x/app.min.js.map" in sourcemap_intel.candidate_map_urls("https://x/app.min.js")


def test_sourcemap_parse_rejects_non_maps():
    assert sourcemap_intel.parse("not json")["sources"] == []
    assert sourcemap_intel.parse('{"foo": 1}')["sources"] == []   # no version/mappings


def test_sourcemap_analyze_filters_vendor_and_mines_source():
    smap = {
        "version": 3, "mappings": "AAAA",
        "sources": ["webpack:///src/app.js", "node_modules/react/index.js"],
        "sourcesContent": ['const api = "/api/v1/users"; const feature_flags = {};', "vendor"],
    }
    parsed = sourcemap_intel.parse(json.dumps(smap))
    a = sourcemap_intel.analyze(parsed)
    assert "webpack:///src/app.js" in a["sources"]
    assert all("node_modules" not in s for s in a["sources"])     # vendor dropped
    assert any("/api/v1/users" in e for e in a["endpoints"])
    assert a["feature_flags"]


# ── exposure_scan ────────────────────────────────────────────────
def _check(path):
    return next(c for c in exposure_scan.EXPOSURE_CHECKS if c["path"] == path)


def test_exposure_env_requires_content_signature():
    env = _check(".env")
    f = exposure_scan.classify(env, 200, "APP_KEY=base64:abcd\nDB_PASSWORD=hunter2\n")
    assert f and f["severity"] == "critical" and f["family"] == "config_exposure"
    # a catch-all SPA 200 with no signature is NOT a finding
    assert exposure_scan.classify(env, 200, "<html><body>home</body></html>") is None
    # a 404 is never a finding
    assert exposure_scan.classify(env, 404, "APP_KEY=x") is None


def test_exposure_baseline_guard_defeats_catchall_200():
    env = _check(".env")
    # identical to the not-found baseline => suppressed even with a signature match
    assert exposure_scan.classify(env, 200, "SECRET=1", baseline_body="SECRET=1") is None


def test_exposure_git_config_and_reconstruct():
    git = _check(".git/config")
    assert exposure_scan.classify(git, 200, "[core]\n\trepositoryformatversion = 0")["family"] == "git_exposure"
    gr = exposure_scan.git_reconstruct_finding([".git/HEAD", ".git/config"])
    assert gr["family"] == "git_exposure" and "source" in gr["title"].lower()


def test_exposure_directory_listing_and_harvest():
    html = ('<a href="secret.bak">x</a><a href="notes.md">y</a>'
            '<a href="data.txt">z</a><a href="../up">no</a>')
    assert exposure_scan.looks_like_listing(html)
    listed = exposure_scan.parse_listing(html)
    assert "secret.bak" in listed and "../up" not in listed
    assert exposure_scan.is_harvestable("secret.bak")
    assert not exposure_scan.is_harvestable("index.html")


def test_exposure_nullbyte_variants():
    nv = exposure_scan.nullbyte_variants("files/keystore.kdbx")
    assert any("%2500.md" in v for v in nv) and any("%00.txt" in v for v in nv)


# ── cloud_iam (offline IaC IAM analysis) ─────────────────────────
def test_cloud_iam_cfn_wildcard_and_public_bucket():
    cfn = {"Resources": {
        "AdminRole": {"Type": "AWS::IAM::Role", "Properties": {"Policies": [
            {"PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}},
        "Bucket": {"Type": "AWS::S3::Bucket", "Properties": {"AccessControl": "PublicRead"}},
    }}
    findings = cloud_iam.analyze(cloud_iam.normalize("aws", cfn))
    cats = {f["tags"][2] for f in findings}
    assert "cloud_iam_wildcard_action" in cats and "cloud_public_resource" in cats
    wild = next(f for f in findings if f["tags"][2] == "cloud_iam_wildcard_action")
    assert wild["severity"] == "critical" and wild["confidence"] == "confirmed"


def test_cloud_iam_terraform_privilege_escalation():
    tf = {"resources": [{"type": "aws_iam_policy", "name": "p", "values": {"name": "p", "policy": {
        "Statement": [{"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "*"}]}}}]}
    findings = cloud_iam.analyze(cloud_iam.normalize("aws", tf))
    assert any(f["tags"][2] == "cloud_iam_privilege_escalation" for f in findings)


def test_cloud_iam_gcp_alluser_binding_is_public():
    gcp = {"bindings": [{"role": "roles/viewer", "members": ["allUsers"]}],
           "resources": [{"type": "gcs_bucket", "name": "b"}]}
    findings = cloud_iam.analyze(cloud_iam.normalize("gcp", gcp))
    assert any(f["tags"][2] == "cloud_public_resource" for f in findings)


def test_cloud_iam_graceful_without_document():
    r = cloud_iam.run_cloud_iam(iac_doc=None, save_output=False)
    assert r["metadata"].get("skipped") and r["cloud_iam"]["finding_count"] == 0


# ── fingerprint_scan ─────────────────────────────────────────────
def test_fingerprint_headers_cookies_body():
    techs = fingerprint_scan.fingerprint(
        {"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3"},
        "PHPSESSID=abc; path=/",
        '<meta name="generator" content="WordPress 6.1"><script src="jquery-3.3.1.min.js"></script>',
    )
    names = {t["name"] for t in techs}
    assert {"nginx", "PHP", "WordPress"} <= names
    assert any(t["name"] == "jQuery" and t["version"] == "3.3.1" for t in techs)


def test_fingerprint_version_disclosures():
    techs = fingerprint_scan.fingerprint({"Server": "Apache/2.4.49"}, "", "")
    vd = fingerprint_scan.version_disclosures(techs)
    assert any(t["name"] == "Apache" and t["version"] == "2.4.49" for t in vd)


def test_fingerprint_dedup_drops_versionless_duplicate():
    techs = fingerprint_scan.fingerprint({}, "", "jquery-3.3.1.js and data-reactroot")
    jq = [t for t in techs if t["name"] == "jQuery"]
    assert len(jq) == 1 and jq[0]["version"] == "3.3.1"


# ── playbook engine (Round Table advisory) ──────────────────────
def _sample_recon():
    return {
        "target": "example.com", "domain": "example.com",
        "email": {"spf": "", "dmarc": "p=none"},
        "caa_records": [],
        "nuclei": [{"info": {"name": "CORS misconfig", "severity": "medium"},
                    "host": "https://example.com", "matched-at": "https://example.com/"}],
    }


def test_playbook_engine_emits_structured_cards():
    g = playbook_engine.build_guidance(_sample_recon())
    assert g, "expected playbook cards"
    keys = {c.get("key") for c in g}
    assert "email-spoof" in keys and "nuclei" in keys
    # cards carry the structured, human-runnable fields (advisory, not exploitation)
    card = next(c for c in g if c.get("key") == "nuclei")
    for field in ("title", "severity", "confidence", "what_to_test", "how_to_test"):
        assert field in card, field


def test_playbook_engine_consolidate_and_stats():
    g = playbook_engine.build_guidance(_sample_recon())
    cons = playbook_engine.consolidate(g)
    stats = playbook_engine.guidance_stats(g)
    assert len(cons) <= len(g) and stats["total"] == len(g)
    assert "by_severity" in stats


def test_playbook_adapter_maps_pipeline_result():
    cr = {"metadata": {"target_domain": "example.com"},
          "dns_intel": {"dns_intel": {"email": {"spf": "", "dmarc": "p=none"}, "caa_records": []}},
          "nuclei": [{"info": {"name": "X", "severity": "high"}, "host": "https://example.com",
                      "matched-at": "https://example.com/"}]}
    ctx = playbook.build_recon_context(cr, "example.com")
    assert ctx["domain"] == "example.com"
    assert ctx["email"]["dmarc"] == "p=none"          # only populated because data was present
    assert isinstance(ctx["nuclei"], list) and ctx["nuclei"]


def test_playbook_adapter_does_not_invent_email_card():
    # no email data in the result => email key omitted => no false "missing SPF/DMARC" assumption
    ctx = playbook.build_recon_context({"metadata": {"target_domain": "example.com"}}, "example.com")
    assert "email" not in ctx


def test_playbook_run_with_explicit_recon():
    r = playbook.run_playbook(recon=_sample_recon(), save_output=False)
    assert r["metadata"]["scan_type"] == "playbook"
    assert r["playbook"]["card_count"] == len(r["playbook"]["cards"])
    assert any(c.get("key") == "email-spoof" for c in r["playbook"]["cards"])


# ── scope engine (Phase 0 envelope — apolaki scope enforcement) ──
def test_scope_engine_in_and_out_of_scope():
    eng = scope_engine.ScopeEngine()
    eng.load_manual(["example.com"], [], "TestProgram")
    ok, _ = eng.validate("example.com")
    assert ok is True
    ok_sub, _ = eng.validate("sub.example.com")   # bare domain covers subdomains
    assert ok_sub is True
    bad, reason = eng.validate("evil.com")
    assert bad is False


def test_scope_engine_deny_overrides_allow():
    eng = scope_engine.ScopeEngine()
    eng.load_manual(["example.com"], ["secret.example.com"], "P")
    blocked, reason = eng.validate("secret.example.com")
    assert blocked is False and "out of scope" in reason.lower()


def test_scope_engine_wildcard_match():
    eng = scope_engine.ScopeEngine()
    eng.load_manual(["*.example.com"], [], "P")
    ok, _ = eng.validate("api.example.com")
    assert ok is True


def test_scope_parse_plain_sections():
    parsed = scope_engine.parse_scope("example.com\napi.example.com\n")
    ins, outs = scope_engine.web_targets(parsed)
    assert "example.com" in ins
