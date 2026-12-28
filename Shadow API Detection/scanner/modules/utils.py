"""
ShadowHunter — Shared Scanner Utilities
========================================
Common utility functions used across multiple scanner modules.
Consolidates duplicate code (path normalization, HTTP method guessing)
into a single shared module.
"""

import re


def normalize_path(path):
    """
    Normalize a URL path for deduplication.

    Lowercases, strips trailing slashes, removes query strings and fragments,
    collapses multiple slashes, and ensures a leading slash.

    Args:
        path: The URL path string to normalize.

    Returns:
        Normalized path string.
    """
    # Lowercase
    path = path.lower().strip()
    # Remove trailing slashes
    path = path.rstrip('/')
    # Remove query strings
    if '?' in path:
        path = path.split('?')[0]
    # Remove fragment
    if '#' in path:
        path = path.split('#')[0]
    # Collapse multiple slashes
    path = re.sub(r'/+', '/', path)
    # Ensure leading slash
    if not path.startswith('/'):
        path = '/' + path
    return path


def guess_http_method(path):
    """
    Guess the HTTP method based on path keywords.

    Args:
        path: The URL path to analyze.

    Returns:
        Guessed HTTP method string (GET, POST, PUT, or DELETE).
    """
    path_lower = path.lower()
    
    from scanner.modules.wayback_scanner import EXCLUDE_PATTERNS
    if EXCLUDE_PATTERNS.search(path_lower) or re.search(r'\.(html|htm|md|txt|xml)(\?|$)', path_lower):
        return 'GET'

    if re.search(r'\b(create|register|upload|import|bulk-create|login|signup|submit)\b', path_lower):
        return 'POST'
    elif re.search(r'\b(update|edit|modify)\b', path_lower):
        return 'PUT'
    elif re.search(r'\b(delete|remove|destroy)\b', path_lower):
        return 'DELETE'
    return 'GET'
