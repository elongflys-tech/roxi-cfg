import json
from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import sync_direct_domains as sdd  # noqa: E402


def _make_base_sets(**overrides):
    base = {
        "mc_geoloc_cn": {"baidu.com", "already-covered.com"},
        "mc_not_cn": {"google.com", "c.mi.com"},
        "mc_cn": {
            "ucweb.com",
            "allawnfs.com",
            "bilibili.com",
            "biliapi.net",
            "sub.bilibili.com",
            "mi.com",
            "google.com",
            "ctrip.sg",
            "ap-southeast-3.myhuaweicloud.com",
            "already-covered.com",
            "example.cn",
        },
        "mc_gfw": {"google.com", "openai.com", "blocked.badparent.com"},
        "mc_greatfire": {"telegram.org"},
        "ls_direct": {
            "ucweb.com",
            "allawnfs.com",
            "bilibili.com",
            "biliapi.net",
            "sub.bilibili.com",
            "mi.com",
            "google.com",
            "ctrip.sg",
            "ap-southeast-3.myhuaweicloud.com",
            "already-covered.com",
            "example.cn",
        },
        "ls_proxy": {"github.com", "aliexpress.com"},
        "acl_curated": {
            "ucweb.com",
            "allawnfs.com",
            "bilibili.com",
            "sub.bilibili.com",
            "single-source-poison.com",
            "mi.com",
            "badparent.com",
            "google.com",
            "aliexpress.com",
            "ctrip.sg",
            "ap-southeast-3.myhuaweicloud.com",
            "already-covered.com",
            "example.cn",
        },
        "bm_cn": {"biliapi.net"},
        "bm_global": {"netflix.com"},
    }
    base.update(overrides)
    return base


def _seed_pinned(extra=()):
    # At least 20 domains to satisfy MIN_OUTPUT_DOMAINS
    seeds = {f"cdn{i}.domestic-app.com" for i in range(1, 22)}
    seeds.update({"quark.cn", "qcloud.com"})
    seeds.update(extra)
    return seeds


class SyncDirectDomainsTests(unittest.TestCase):
    def test_consensus_requires_both_broad_cn_sources(self):
        sets = _make_base_sets()
        result = sdd.compute_direct_domains(
            sets,
            pinned_domains=_seed_pinned(),
            deny_domains={"gstatic.com"},
            proxy_ruleset_domains={"googleapis.com"},
        )
        self.assertIn("ucweb.com", result)
        self.assertIn("allawnfs.com", result)
        self.assertIn("bilibili.com", result)
        self.assertIn("biliapi.net", result)
        # Single-source entry not in mc_cn & ls_direct is rejected
        self.assertNotIn("single-source-poison.com", result)
        # Already covered by geolocation-cn is skipped
        self.assertNotIn("already-covered.com", result)
        # Unpinned .cn is skipped (while pinned quark.cn is preserved)
        self.assertNotIn("example.cn", result)
        self.assertIn("quark.cn", result)
        # Child sub.bilibili.com collapsed under bilibili.com
        self.assertNotIn("sub.bilibili.com", result)

    def test_anti_pollution_blocks_direct_parent_and_child_proxy_conflicts(self):
        sets = _make_base_sets()
        result = sdd.compute_direct_domains(
            sets,
            pinned_domains=_seed_pinned(),
            deny_domains={"gstatic.com"},
            proxy_ruleset_domains={"googleapis.com"},
        )
        self.assertNotIn("google.com", result)
        self.assertNotIn("aliexpress.com", result)
        # mi.com has c.mi.com in mc_not_cn; badparent.com has blocked.badparent.com in mc_gfw
        self.assertNotIn("mi.com", result)
        self.assertNotIn("badparent.com", result)
        # Foreign ccTLD and overseas cloud region prefix excluded
        self.assertNotIn("ctrip.sg", result)
        self.assertNotIn("ap-southeast-3.myhuaweicloud.com", result)

    def test_pinned_conflict_with_proxy_ruleset_trips_guardrail(self):
        sets = _make_base_sets()
        with self.assertRaises(sdd.GuardrailError):
            sdd.compute_direct_domains(
                sets,
                pinned_domains=_seed_pinned({"gstatic.com"}),
                deny_domains=set(),
                proxy_ruleset_domains={"gstatic.com"},
            )

    def test_upstream_truncation_trips_guardrail(self):
        raw = {
            "mc_geoloc_cn": '{"version":2,"rules":[{"domain_suffix":["a.com"]}]}',
            "mc_not_cn": '{"version":2,"rules":[{"domain_suffix":["b.com"]}]}',
            "mc_cn": '{"version":2,"rules":[{"domain_suffix":["c.com"]}]}',
            "mc_gfw": '{"version":2,"rules":[{"domain_suffix":["d.com"]}]}',
            "mc_greatfire": '{"version":2,"rules":[{"domain_suffix":["e.com"]}]}',
            "ls_direct": "payload:\n  - '+.c.com'\n",
            "ls_proxy": "payload:\n  - '+.b.com'\n",
            "acl_cn": "DOMAIN-SUFFIX,c.com\n",
            "acl_media": "",
            "bm_cn": "c.com\n",
            "bm_global": "b.com\n",
        }
        with self.assertRaises(sdd.GuardrailError):
            sdd.parse_upstream_sets(raw)

    def test_churn_circuit_breaker_decisions(self):
        old_set = {f"d{i}.com" for i in range(100)}
        # Identical -> no_change
        dec, _ = sdd.evaluate_churn_decision(old_set, set(old_set))
        self.assertEqual(dec, "no_change")

        # Small addition (5%) -> auto_merge
        small_new = set(old_set) | {f"new{i}.com" for i in range(5)}
        dec, _ = sdd.evaluate_churn_decision(old_set, small_new)
        self.assertEqual(dec, "auto_merge")

        # Large addition (30%) -> open_pr unless allow_large_delta=True
        large_new = set(old_set) | {f"new{i}.com" for i in range(30)}
        dec, _ = sdd.evaluate_churn_decision(old_set, large_new)
        self.assertEqual(dec, "open_pr")
        dec_override, _ = sdd.evaluate_churn_decision(
            old_set, large_new, allow_large_delta=True
        )
        self.assertEqual(dec_override, "auto_merge")

        # Removal > max_removed -> open_pr even if total churn ratio is below cap
        big_old = {f"d{i}.com" for i in range(500)}
        removed_25 = set(list(big_old)[25:])
        dec, _ = sdd.evaluate_churn_decision(big_old, removed_25, max_removed=20)
        self.assertEqual(dec, "open_pr")

    def test_repo_static_files_have_zero_pinned_vs_proxy_overlap(self):
        pinned = sdd.parse_plain_domain_lines(
            (REPO_ROOT / "rules" / "pinned-direct-domains.txt").read_text(encoding="utf-8")
        )
        deny = sdd.parse_plain_domain_lines(
            (REPO_ROOT / "rules" / "deny-direct-domains.txt").read_text(encoding="utf-8")
        )
        proxy = sdd.parse_singbox_ruleset_json(
            (REPO_ROOT / "proxy-domains.json").read_text(encoding="utf-8")
        )
        direct = sdd.parse_singbox_ruleset_json(
            (REPO_ROOT / "direct-domains.json").read_text(encoding="utf-8")
        )
        hard_proxy = deny | proxy
        for d in pinned | direct:
            self.assertFalse(
                sdd.has_suffix_in(d, hard_proxy),
                f"Direct domain {d} overlaps with proxy/deny set",
            )
        rendered = sdd.render_singbox_source_json(sorted(direct))
        parsed = json.loads(rendered)
        self.assertEqual(parsed["version"], 2)


if __name__ == "__main__":
    unittest.main()
