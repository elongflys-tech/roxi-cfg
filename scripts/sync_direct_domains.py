#!/usr/bin/env python3
"""Multi-source consensus builder and safety gate for direct-domains.json.

Extracts domestic non-.cn domains that are:
  1. Curated by ACL4SSR (ChinaDomain/ChinaMedia) or blackmatrix7 (China_Domain), AND
  2. Independently present in BOTH MetaCubeX (cn) AND Loyalsoldier (direct), AND
  3. Not yet covered by baseline geolocation-cn, AND
  4. Completely disjoint (domain, parent, and child levels) from proxy/GFW/global lists.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import sys
import time
import urllib.request
from typing import Dict, Iterable, List, Mapping, Sequence, Set, Tuple

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
IPV4_RE = re.compile(r"^\d+(?:\.\d+){3}$")

# Regional ccTLDs outside Mainland China excluded from automatic upstream import.
FOREIGN_CCTLDS: Set[str] = {
    "au", "br", "ca", "ch", "de", "es", "eu", "fr", "hk", "id", "in", "it",
    "jp", "kr", "mo", "my", "nl", "nz", "ph", "ru", "se", "sg", "th", "tw",
    "uk", "us", "vn",
}

OVERSEAS_PREFIX_RE = re.compile(
    r"^(?:"
    r"ap-(?:southeast|northeast|east|south)-\d+"
    r"|us-(?:east|west|central)-\d+"
    r"|eu-(?:west|central|north|south)-\d+"
    r"|me-(?:east|south|central)-\d+"
    r"|sa-east-\d+"
    r"|af-south-\d+"
    r"|intl|inter|global|oversea|overseas"
    r")\."
)

UPSTREAM_URLS: Dict[str, str] = {
    "mc_geoloc_cn": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-cn.json",
    "mc_not_cn": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/geolocation-!cn.json",
    "mc_cn": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/cn.json",
    "mc_gfw": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/gfw.json",
    "mc_greatfire": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geosite/greatfire.json",
    "ls_direct": "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt",
    "ls_proxy": "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/proxy.txt",
    "acl_cn": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaDomain.list",
    "acl_media": "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/ChinaMedia.list",
    "bm_cn": "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/China/China_Domain.txt",
    "bm_global": "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash/Global/Global_Domain.txt",
}

# Minimum entry counts protecting against upstream truncation, empty responses, or format drift.
MIN_SOURCE_COUNTS: Dict[str, int] = {
    "mc_geoloc_cn": 3000,
    "mc_not_cn": 10000,
    "mc_cn": 50000,
    "mc_gfw": 3000,
    "mc_greatfire": 5,
    "ls_direct": 50000,
    "ls_proxy": 10000,
    "acl_curated": 400,
    "bm_cn": 1500,
    "bm_global": 15000,
}

MIN_OUTPUT_DOMAINS = 20
MAX_OUTPUT_DOMAINS = 2500
MAX_OUTPUT_BYTES = 65536


class GuardrailError(RuntimeError):
    """Raised when an upstream sanity check or safety invariant fails."""


def normalize_domain(raw: str) -> str:
    d = raw.strip().lower().lstrip("+.")
    if not d or len(d) > 253 or IPV4_RE.match(d) or not DOMAIN_RE.match(d):
        return ""
    return d


def parse_singbox_ruleset_json(text: str) -> Set[str]:
    data = json.loads(text)
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise GuardrailError("Invalid sing-box rule-set JSON structure")
    out: Set[str] = set()
    for rule in data["rules"]:
        if not isinstance(rule, dict):
            continue
        for key in ("domain_suffix", "domain"):
            vals = rule.get(key) or []
            for v in vals:
                if isinstance(v, str):
                    nd = normalize_domain(v)
                    if nd:
                        out.add(nd)
    return out


def parse_loyalsoldier_yaml(text: str) -> Set[str]:
    out: Set[str] = set()
    for match in re.finditer(r"['\"]?(?:\+\.)?([a-zA-Z0-9.-]+\.[a-zA-Z0-9-]{2,})['\"]?", text):
        token = match.group(1)
        if token.lower() == "payload":
            continue
        nd = normalize_domain(token)
        if nd:
            out.add(nd)
    return out


def parse_clash_list(text: str) -> Set[str]:
    out: Set[str] = set()
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        if s.startswith("DOMAIN-SUFFIX,") or s.startswith("DOMAIN,"):
            parts = s.split(",")
            if len(parts) >= 2:
                nd = normalize_domain(parts[1])
                if nd:
                    out.add(nd)
    return out


def parse_plain_domain_lines(text: str) -> Set[str]:
    out: Set[str] = set()
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        nd = normalize_domain(s)
        if nd:
            out.add(nd)
    return out


def has_suffix_in(domain: str, pool: Set[str]) -> bool:
    parts = domain.split(".")
    for i in range(len(parts) - 1):
        if ".".join(parts[i:]) in pool:
            return True
    return False


def build_parent_index(domains: Iterable[str]) -> Set[str]:
    """Return every proper parent domain (2+ labels) of all domains in `domains`."""
    parents: Set[str] = set()
    for d in domains:
        parts = d.split(".")
        for i in range(1, len(parts) - 1):
            parents.add(".".join(parts[i:]))
    return parents


def collapse_subdomains(domains: Iterable[str]) -> List[str]:
    pool = set(domains)
    collapsed: List[str] = []
    for d in sorted(pool):
        parts = d.split(".")
        if any(".".join(parts[i:]) in pool for i in range(1, len(parts) - 1)):
            continue
        collapsed.append(d)
    return collapsed


def is_foreign_or_overseas_variant(domain: str) -> bool:
    tld = domain.rsplit(".", 1)[-1]
    if tld in FOREIGN_CCTLDS:
        return True
    if OVERSEAS_PREFIX_RE.search(domain):
        return True
    return False


def fetch_url(url: str, timeout: int = 25, retries: int = 3) -> str:
    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "roxi-cfg-ruleset-sync/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status != 200:
                    raise GuardrailError(f"HTTP {resp.status} fetching {url}")
                return resp.read().decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            if attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
    raise GuardrailError(f"Failed to fetch {url}: {last_err}")


def fetch_all_upstreams(urls: Mapping[str, str] = UPSTREAM_URLS) -> Dict[str, str]:
    results: Dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        future_map = {pool.submit(fetch_url, url): key for key, url in urls.items()}
        for fut, key in future_map.items():
            results[key] = fut.result()
    return results


def parse_upstream_sets(
    raw_texts: Mapping[str, str],
    min_counts: Mapping[str, int] = MIN_SOURCE_COUNTS,
) -> Dict[str, Set[str]]:
    parsed: Dict[str, Set[str]] = {
        "mc_geoloc_cn": parse_singbox_ruleset_json(raw_texts["mc_geoloc_cn"]),
        "mc_not_cn": parse_singbox_ruleset_json(raw_texts["mc_not_cn"]),
        "mc_cn": parse_singbox_ruleset_json(raw_texts["mc_cn"]),
        "mc_gfw": parse_singbox_ruleset_json(raw_texts["mc_gfw"]),
        "mc_greatfire": parse_singbox_ruleset_json(raw_texts["mc_greatfire"]),
        "ls_direct": parse_loyalsoldier_yaml(raw_texts["ls_direct"]),
        "ls_proxy": parse_loyalsoldier_yaml(raw_texts["ls_proxy"]),
        "acl_curated": parse_clash_list(raw_texts["acl_cn"]) | parse_clash_list(raw_texts["acl_media"]),
        "bm_cn": parse_plain_domain_lines(raw_texts["bm_cn"]),
        "bm_global": parse_plain_domain_lines(raw_texts["bm_global"]),
    }
    for key, floor in min_counts.items():
        actual = len(parsed.get(key, set()))
        if actual < floor:
            raise GuardrailError(
                f"Upstream source '{key}' returned {actual} domains (below safety floor {floor})"
            )
    return parsed


def compute_direct_domains(
    upstream_sets: Mapping[str, Set[str]],
    pinned_domains: Set[str],
    deny_domains: Set[str],
    proxy_ruleset_domains: Set[str],
) -> List[str]:
    if not pinned_domains:
        raise GuardrailError("Pinned direct domain list must not be empty")

    hard_proxy = set(proxy_ruleset_domains) | set(deny_domains)
    hard_proxy_parents = build_parent_index(proxy_ruleset_domains)

    # Pinned domains must NEVER overlap with proxy-domains.json or hard-denied domains.
    for p in sorted(pinned_domains):
        if has_suffix_in(p, hard_proxy) or p in hard_proxy_parents:
            raise GuardrailError(
                f"Pinned direct domain '{p}' conflicts with force-proxy / deny list"
            )

    upstream_proxy_all = (
        hard_proxy
        | upstream_sets["mc_not_cn"]
        | upstream_sets["mc_gfw"]
        | upstream_sets["mc_greatfire"]
        | upstream_sets["ls_proxy"]
        | upstream_sets["bm_global"]
    )
    blocked_subdomain_parents = build_parent_index(
        hard_proxy
        | upstream_sets["mc_not_cn"]
        | upstream_sets["mc_gfw"]
        | upstream_sets["mc_greatfire"]
        | upstream_sets["ls_proxy"]
    )

    curated_candidates = upstream_sets["acl_curated"] | upstream_sets["bm_cn"]
    mc_cn = upstream_sets["mc_cn"]
    ls_direct = upstream_sets["ls_direct"]
    geoloc_cn = upstream_sets["mc_geoloc_cn"]

    extracted: Set[str] = set()
    for d in curated_candidates:
        if d.endswith(".cn") or is_foreign_or_overseas_variant(d):
            continue
        # Require consensus across curated source + BOTH independent broad daily CN builds
        if not (has_suffix_in(d, mc_cn) and has_suffix_in(d, ls_direct)):
            continue
        # Skip domains already covered by baseline geolocation-cn
        if has_suffix_in(d, geoloc_cn):
            continue
        # Reject any domain matching or parenting proxy/GFW/!cn/Global entries
        if has_suffix_in(d, upstream_proxy_all) or d in blocked_subdomain_parents:
            continue
        extracted.add(d)

    merged = collapse_subdomains(extracted | set(pinned_domains))

    # Final post-condition verification
    for p in pinned_domains:
        if not has_suffix_in(p, set(merged)):
            raise GuardrailError(f"Pinned domain '{p}' missing after merge")
    for d in merged:
        if has_suffix_in(d, hard_proxy):
            raise GuardrailError(f"Merged domain '{d}' violates hard proxy exclusion")

    if not (MIN_OUTPUT_DOMAINS <= len(merged) <= MAX_OUTPUT_DOMAINS):
        raise GuardrailError(
            f"Merged domain count {len(merged)} outside safety bounds "
            f"[{MIN_OUTPUT_DOMAINS}, {MAX_OUTPUT_DOMAINS}]"
        )

    return merged


def render_singbox_source_json(domains: Sequence[str]) -> str:
    payload = {
        "version": 2,
        "rules": [
            {
                "domain_suffix": list(domains),
            }
        ],
    }
    rendered = json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
    if len(rendered.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise GuardrailError(
            f"Rendered JSON size {len(rendered.encode('utf-8'))} exceeds {MAX_OUTPUT_BYTES} bytes"
        )
    return rendered


def evaluate_churn_decision(
    old_domains: Set[str],
    new_domains: Set[str],
    *,
    max_churn_ratio: float = 0.15,
    max_removed: int = 20,
    allow_large_delta: bool = False,
) -> Tuple[str, Dict[str, object]]:
    added = sorted(new_domains - old_domains)
    removed = sorted(old_domains - new_domains)
    if not added and not removed:
        decision = "no_change"
        churn_ratio = 0.0
    else:
        churn_ratio = (len(added) + len(removed)) / max(len(old_domains), 1)
        if allow_large_delta or (churn_ratio <= max_churn_ratio and len(removed) <= max_removed):
            decision = "auto_merge"
        else:
            decision = "open_pr"
    report: Dict[str, object] = {
        "decision": decision,
        "old_count": len(old_domains),
        "new_count": len(new_domains),
        "added_count": len(added),
        "removed_count": len(removed),
        "churn_ratio": round(churn_ratio, 4),
        "added_sample": added[:40],
        "removed_sample": removed[:40],
    }
    return decision, report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync direct-domains.json from public rule lists")
    repo_root = Path(__file__).resolve().parent.parent
    parser.add_argument("--direct-json", type=Path, default=repo_root / "direct-domains.json")
    parser.add_argument("--proxy-json", type=Path, default=repo_root / "proxy-domains.json")
    parser.add_argument(
        "--pinned-file", type=Path, default=repo_root / "rules" / "pinned-direct-domains.txt"
    )
    parser.add_argument(
        "--deny-file", type=Path, default=repo_root / "rules" / "deny-direct-domains.txt"
    )
    parser.add_argument("--max-churn-ratio", type=float, default=0.15)
    parser.add_argument("--max-removed", type=int, default=20)
    parser.add_argument("--allow-large-delta", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--report-json", type=Path, default=None)
    args = parser.parse_args(argv)

    pinned = parse_plain_domain_lines(args.pinned_file.read_text(encoding="utf-8"))
    deny = parse_plain_domain_lines(args.deny_file.read_text(encoding="utf-8"))
    proxy_domains = parse_singbox_ruleset_json(args.proxy_json.read_text(encoding="utf-8"))
    old_domains = (
        parse_singbox_ruleset_json(args.direct_json.read_text(encoding="utf-8"))
        if args.direct_json.exists()
        else set()
    )

    raw_texts = fetch_all_upstreams()
    upstream_sets = parse_upstream_sets(raw_texts)
    merged_list = compute_direct_domains(upstream_sets, pinned, deny, proxy_domains)
    rendered = render_singbox_source_json(merged_list)

    decision, report = evaluate_churn_decision(
        old_domains,
        set(merged_list),
        max_churn_ratio=args.max_churn_ratio,
        max_removed=args.max_removed,
        allow_large_delta=args.allow_large_delta,
    )
    report["bytes"] = len(rendered.encode("utf-8"))

    if not args.dry_run and decision != "no_change":
        args.direct_json.write_text(rendered, encoding="utf-8")

    if args.report_json:
        args.report_json.write_text(
            json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8"
        )

    print(
        f"[sync_direct_domains] decision={decision} old={report['old_count']} "
        f"new={report['new_count']} (+{report['added_count']} / -{report['removed_count']}, "
        f"churn={report['churn_ratio']:.2%}, size={report['bytes']}B)"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except GuardrailError as err:
        print(f"[sync_direct_domains] GUARDRAIL TRIPPED: {err}", file=sys.stderr)
        sys.exit(2)
