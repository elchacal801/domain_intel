#!/usr/bin/env python3
"""Tests for the sources added in December 2026."""

import csv
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import build_frontend_data
import discover_new_domains as new
import discover_offensive_ai as oa
import enrich_phishtank as feeds
import export_stix
import merge_lists_v3b as merge


class TestDropInactive:
    active = {f"live{i}.test" for i in range(merge.LIVENESS_MIN_ACTIVE)}

    def test_only_domains_checked_and_found_dead_are_removed(self):
        dea = {"live1.test", "dead.test", "sub.dead.test", "unchecked.test"}
        kept = merge.drop_inactive(dea, self.active | {"dead.test"}, self.active)
        assert kept == {"live1.test", "sub.dead.test", "unchecked.test"}

    @pytest.mark.parametrize("active", [set(), {"live1.test"}])
    def test_an_outage_removes_nothing(self, active):
        assert merge.drop_inactive({"a.test"}, {"a.test"}, active) == {"a.test"}


class TestReportLists:
    def test_parses_json_text_and_urls(self):
        assert feeds.parse_report_list('["A.test", "b.test"]') == {"a.test", "b.test"}
        assert feeds.parse_report_list("# note\na.test\nhttps://b.test/login\n") == {"a.test", "b.test"}

    def _run(self, tmp_path, monkeypatch, lists):
        monkeypatch.setattr(feeds, "CACHE_DB_PATH", str(tmp_path / "c" / "c.db"))
        monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
        src, out = tmp_path / "in.csv", tmp_path / "phishtank_matches.csv"
        src.write_text("domain\ncert.test\ncommunity.test\nclean.test\n")

        def download(url, timeout=120):
            for name, body in lists.items():
                if url == feeds.REPORT_LISTS[name]:
                    return MagicMock(content=body)
            raise feeds.requests.ConnectionError("down")
        with patch.object(feeds, "_download", side_effect=download):
            feeds.run(str(src), str(out))
        return {r["domain"]: r for r in csv.DictReader(out.open())}

    def test_only_the_reviewed_list_is_evidence_of_malice(self, tmp_path, monkeypatch):
        got = self._run(tmp_path, monkeypatch, {
            "CERT Polska": b"cert.test\n", "PhishDestroy": b'["community.test"]'})
        assert set(got) == {"cert.test", "community.test"}
        assert got["community.test"]["cert_pl_match"] == ""

        evidence = export_stix.load_evidence(str(tmp_path))
        labels = {d: export_stix.assess_domain({"domain": d}, evidence)["labels"][0] for d in got}
        assert labels == {"cert.test": "malicious-activity", "community.test": "anomalous-activity"}

    def test_dead_domains_are_not_exported_on_a_community_report(self):
        evidence = {"allow": set(), "feeds": {}, "vt": {}, "fingerprints": {}, "disposable": set(),
                    "community": {"gone.test": "PhishDestroy"}}
        assert export_stix.assess_domain({"domain": "gone.test", "error": "NXDOMAIN"}, evidence) is None

    def test_dashboard_loads_and_scores_the_new_columns(self):
        fields = build_frontend_data.OPTIONAL_FILES["phishtank_matches"]["fields"]
        assert {"cert_pl_match", "community_reports"} <= set(fields)
        score = build_frontend_data.compute_risk_score
        assert score({"phishtank_cert_pl_match": "True"})[0] >= 50
        assert score({"phishtank_community_reports": "PhishDestroy"})[0] == score({})[0]


class TestPhishTankFalseAlarms:
    def test_abused_links_on_popular_sites_are_not_reports_about_the_site(self):
        found = {h: "u" for h in ("www.google.co.kr", "ad.doubleclick.net", "bad.test")}
        assert set(feeds.drop_popular(found, {"google.co.kr", "doubleclick.net"})) == {"bad.test"}

    def test_key_does_not_reach_the_log_through_the_retry_helper(self, monkeypatch, caplog):
        monkeypatch.setattr("time.sleep", lambda s: None)
        response = feeds.requests.Response()
        response.status_code, response.url = 429, feeds.URLHAUS_URL.format(key="secret-key")
        with patch.object(feeds.requests, "get", return_value=response), caplog.at_level("DEBUG"):
            with pytest.raises(feeds.requests.RequestException) as error:
                feeds._download(response.url)
        assert "HTTP 429" in caplog.text
        assert "secret-key" not in caplog.text + str(error.value)


class TestOffensiveAI:
    targets = {"google.com", "github.com", "citi.com"}
    row = {"agents": "artex:confirmed", "first_seen": "", "last_seen": "", "source": "s"}

    @pytest.mark.parametrize("domain,brand", [
        ("google-promotion.example.info", "google.com"),
        ("mail.google.com", ""),            # the brand itself
        ("someone.github.io", ""),          # hosting, not an imitation
        ("citi-parking.test", ""),          # too short to be distinctive
        ("googleplexus.test", ""),          # not a whole word
    ])
    def test_brand_lookalikes(self, domain, brand):
        assert oa.imitated_brand(domain, oa.brand_names(self.targets), self.targets) == brand

    def test_reports_known_domains_and_ignores_the_rest(self):
        rows = [{**self.row, "domain": d} for d in ("ours.test", "other.test")]
        got = oa.find_matches(rows, {"ours.test"}, self.targets)
        assert [(r["domain"], r["reason"]) for r in got] == [("ours.test", "monitored domain")]

    def test_follows_pages_on_the_same_site_only(self):
        def page(name, nxt):
            return MagicMock(json=lambda: {"data": [{"name": name, "agents": {"artex": "probable"}}],
                                           "meta": {"next": nxt}})
        with patch.object(oa, "_get", side_effect=[page("a.test", "/api/v1/domains?offset=1"),
                                                   page("b.test", None)]):
            assert [r["domain"] for r in oa.fetch_agency()] == ["a.test", "b.test"]
        with patch.object(oa, "_get", return_value=page("a.test", "https://elsewhere.test/")):
            with pytest.raises(ValueError):
                oa.fetch_agency()

    def test_total_outage_keeps_previous_output(self, tmp_path):
        out = tmp_path / "out.csv"
        out.write_text("previous")
        with patch.object(oa, "_get", side_effect=oa.requests.ConnectionError("x")):
            with pytest.raises(oa.SourceUnavailable):
                oa.run("unused", "unused", str(out))
        assert out.read_text() == "previous"


class TestNewDomains:
    def _run(self, tmp_path, monkeypatch, feed):
        monkeypatch.setattr(new, "MIN_FEED_SIZE", 3)
        targets, out = tmp_path / "targets.txt", tmp_path / "out.csv"
        targets.write_text("google.com\n")
        out.write_text("previous")
        with patch.object(new, "fetch_feed", side_effect=[feed]):
            try:
                new.run(str(targets), str(out))
            finally:
                self.output = out.read_text()
        return list(csv.DictReader(out.open()))

    def test_likely_lures_come_first(self, tmp_path, monkeypatch):
        names = ["a-google.test", "rnyaccount-google.test", "unrelated.test", "google.com"]
        got = self._run(tmp_path, monkeypatch, [{"domainname": n} for n in names])
        assert [r["domain"] for r in got] == ["rnyaccount-google.test", "a-google.test"]

    @pytest.mark.parametrize("feed", [[], {"error": "x"}, new.requests.ConnectionError("x")])
    def test_a_bad_feed_keeps_the_previous_output(self, tmp_path, monkeypatch, feed):
        with pytest.raises(new.SourceUnavailable):
            self._run(tmp_path, monkeypatch, feed)
        assert self.output == "previous"
