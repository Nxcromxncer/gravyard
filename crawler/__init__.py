"""gravyard crawler — OSINT crawling & intelligence category.

Authorized use only: crawl and research only sites you own, your home lab,
or targets with written permission (SCOPE.md). Everything here is public
source data: polite rate-limited GETs, robots.txt honoured, scope-locked,
no passwords ever retrieved (see intelligence/breach_checker.py).

Phases per docs/ROADMAP.md:
- engine:      crawl (bfs/dfs), sitemap, robots-aware URL management
- extraction:  emails, social, urls, endpoints, js, metadata, docs, doc-text
- domain:      dns, whois, ct, ip, domain-map
- intelligence: breach, shodan, censys, wayback, dork, social-osint, github, rss
- analysis:    wayback-diff, change-monitor, tech, params, resources
- reporting:   recon (passive battery), report, export
"""

from importlib import import_module

DESCRIPTION = "OSINT crawler & intelligence: site crawling, extraction, domain/external intel, reports"

TOOL_MODULES = [
    # engine — crawl fundamentals
    "crawler.engine.crawler",
    "crawler.engine.sitemap",
    # extraction — information harvesting
    "crawler.extraction.email_harvester",
    "crawler.extraction.social_harvester",
    "crawler.extraction.url_extractor",
    "crawler.extraction.endpoint_collector",
    "crawler.extraction.js_analyzer",
    "crawler.extraction.metadata_extractor",
    "crawler.extraction.document_collector",
    "crawler.extraction.document_extractor",
    # domain intelligence
    "crawler.domain.dns_intel",
    "crawler.domain.whois_lookup",
    "crawler.domain.ct_explorer",
    "crawler.domain.ip_intel",
    "crawler.domain.domain_mapper",
    # external intelligence
    "crawler.intelligence.breach_checker",
    "crawler.intelligence.shodan",
    "crawler.intelligence.censys",
    "crawler.intelligence.wayback",
    "crawler.intelligence.search_dorker",
    "crawler.intelligence.social_osint",
    "crawler.intelligence.github_intel",
    "crawler.intelligence.rss_intel",
    # analysis
    "crawler.analysis.wayback_diff",
    "crawler.analysis.change_monitor",
    "crawler.analysis.technology_intel",
    "crawler.analysis.parameter_analyzer",
    "crawler.analysis.resource_mapper",
    # reporting
    "crawler.reporting.aggregator",
    "crawler.reporting.osint_report",
    "crawler.reporting.export",
]


def register(subparsers) -> None:
    for module_path in TOOL_MODULES:
        import_module(module_path).register(subparsers)
