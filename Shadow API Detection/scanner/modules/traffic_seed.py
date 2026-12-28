"""
ShadowHunter — Synthetic Traffic Generator (Infrastructure)
===========================================================
This module is part of the evaluation infrastructure. It maps ground truth 
JSON datasets to synthetic NGINX/Apache server access logs, generating 
specific traffic anomalies (e.g. brute-force, high-error) for testing.
"""
import sys
import os
import json
import random
import datetime

# Ensure project root is in sys.path to import helpers without modifying generate_test_log.py
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '../..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from generate_test_log import (
    NORMAL_IPS, ATTACKER_IPS, NORMAL_UAS, ATTACK_UAS, random_timestamp
)

def generate_endpoint_logs(endpoint, base_dt):
    """
    Generates logs matching the specific traffic pattern defined in the ground truth schema.
    """
    path = endpoint['path']
    method = endpoint['method']
    pattern = endpoint.get('traffic_pattern', 'none')
    
    lines = []
    
    if pattern == 'none':
        return lines
        
    elif pattern == 'normal':
        # 10-30 normal requests spread across 24h
        num_requests = random.randint(10, 30)
        for _ in range(num_requests):
            ip = random.choice(NORMAL_IPS)
            ts = random_timestamp(base_dt, max_offset_hours=24)
            status = random.choice([200] * 15 + [301, 304, 404])
            size = random.randint(200, 15000)
            ua = random.choice(NORMAL_UAS)
            referer = 'https://example.com/'
            lines.append(f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "{referer}" "{ua}"')
            
    elif pattern == 'brute_force':
        # 20-50 concentrated bursts from a few IPs with mostly 401/403 errors
        num_requests = random.randint(20, 50)
        for _ in range(num_requests):
            ip = random.choice(ATTACKER_IPS)
            ts = random_timestamp(base_dt, max_offset_hours=2) # Concentrated burst
            status = random.choice([401] * 6 + [403] * 3 + [200])
            size = random.randint(50, 500)
            ua = random.choice(ATTACK_UAS)
            referer = '-'
            lines.append(f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "{referer}" "{ua}"')
            
    elif pattern == 'high_error':
        # 5-15 requests with 500 or 404 errors indicating broken/abandoned endpoints
        num_requests = random.randint(5, 15)
        for _ in range(num_requests):
            ip = random.choice(NORMAL_IPS + ATTACKER_IPS)
            ts = random_timestamp(base_dt, max_offset_hours=24)
            status = random.choice([404] * 5 + [500] * 3 + [503] * 2)
            size = random.randint(50, 500)
            ua = random.choice(NORMAL_UAS)
            referer = '-'
            lines.append(f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "{referer}" "{ua}"')
            
    return lines

def generate_synthetic_logs(ground_truth_file, output_log_file, seed=None):
    """
    Reads the seeded benchmark JSON and writes a synthetic traffic log file.
    Returns the number of log lines generated.
    """
    if seed is not None:
        random.seed(seed)
        
    with open(ground_truth_file, 'r') as f:
        endpoints = json.load(f)
        
    base_dt = datetime.datetime.now() - datetime.timedelta(days=1)
    
    all_lines = []
    for ep in endpoints:
        all_lines.extend(generate_endpoint_logs(ep, base_dt))
        
    random.shuffle(all_lines)
    
    with open(output_log_file, 'w') as f:
        for line in all_lines:
            f.write(line + '\n')
            
    return len(all_lines)


if __name__ == '__main__':
    # Provide a direct execution test to confirm parseability
    import argparse
    parser = argparse.ArgumentParser(description='Generate logs from benchmark JSON.')
    parser.add_argument('input_json', help='Path to benchmark JSON')
    parser.add_argument('output_log', help='Path to output log file')
    args = parser.parse_args()
    
    count = generate_synthetic_logs(args.input_json, args.output_log)
    print(f"Generated {count} synthetic log lines -> {args.output_log}")
    
    # Contract Check: Ensure log_parser.py can natively parse these logs
    import django
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shadow_hunter.settings')
    django.setup()
    from scanner.modules.log_parser import parse_line
    
    success = 0
    with open(args.output_log, 'r') as f:
        for line in f:
            if parse_line(line):
                success += 1
                
    if success == count:
        print(f"SUCCESS: All {count} lines were successfully parsed by log_parser.py!")
    else:
        print(f"WARNING: log_parser.py parsed {success}/{count} lines.")
