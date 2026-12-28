"""
ShadowHunter OSINT Scanning Modules
====================================
This package contains all the individual scanning modules:
- http_client.py        : Shared robust HTTP client with retry, SSL fallback, pooling
- wayback_scanner.py    : Queries the Wayback Machine CDX API
- js_scraper.py         : Scrapes and analyzes JavaScript source files
- ct_scanner.py         : Queries Certificate Transparency logs
- correlation_engine.py : Cross-references findings from all modules
- risk_scorer.py        : Assigns context-aware risk scores
"""
