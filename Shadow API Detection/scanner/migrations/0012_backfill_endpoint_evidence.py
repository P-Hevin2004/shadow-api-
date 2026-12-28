# Generated manually for safe evidence backfill

import hashlib
from django.db import migrations


def backfill_evidence(apps, schema_editor):
    DiscoveredEndpoint = apps.get_model('scanner', 'DiscoveredEndpoint')
    EndpointEvidence = apps.get_model('scanner', 'EndpointEvidence')
    
    # Process in batches to handle existing database efficiently
    batch_size = 500
    evidence_to_create = []
    
    # Map old source strings to valid choice keys
    source_map = {
        'wayback': 'wayback',
        'javascript': 'javascript',
        'ct_logs': 'ct_logs',
        'server_log': 'server_log',
    }
    
    existing_fingerprints = set(
        EndpointEvidence.objects.values_list('fingerprint', flat=True)
    )
    
    for ep in DiscoveredEndpoint.objects.iterator(chunk_size=1000):
        src = source_map.get(ep.source, 'wayback')
        method = ep.http_method or 'UNKNOWN'
        path = ep.path or '/'
        url = ep.url or ''
        
        raw_key = f"{ep.scan_id}:{src}:{url}:{method}:{path}"
        fp = hashlib.sha256(raw_key.encode('utf-8')).hexdigest()
        
        if fp in existing_fingerprints:
            continue
            
        existing_fingerprints.add(fp)
        
        # Determine verification status
        if ep.is_active is True:
            if ep.response_code and 200 <= ep.response_code < 300:
                v_status = 'ACTIVE_2XX'
            elif ep.response_code and 400 <= ep.response_code < 500:
                v_status = 'ACTIVE_4XX'
            else:
                v_status = 'SAFE_VERIFIED'
        elif ep.is_active is False:
            v_status = 'INACTIVE_TIMEOUT'
        else:
            v_status = 'UNCHECKED'
            
        observed = ep.first_seen or ep.last_seen
        
        evidence_to_create.append(EndpointEvidence(
            scan_id=ep.scan_id,
            endpoint_id=ep.id,
            host='',
            source_type=src,
            evidence_type='route_discovery',
            evidence_value=path,
            source_url=url[:2000],
            source_record_id='',
            observed_at=observed,
            collected_at=ep.discovered_at,
            verification_status=v_status,
            query_status='SUCCESS_WITH_RESULTS',
            raw_metadata={'backfilled': True, 'original_source': ep.source},
            fingerprint=fp,
            quality_scores={
                'freshness': 0.70,
                'reliability': 0.75,
                'provenance': 0.70,
                'verification': 0.80 if ep.is_active is not None else 0.50,
                'corroboration': 0.60,
                'overall_quality': 0.70,
            },
            notes='Safely backfilled from legacy DiscoveredEndpoint record'
        ))
        
        if len(evidence_to_create) >= batch_size:
            EndpointEvidence.objects.bulk_create(evidence_to_create)
            evidence_to_create = []
            
    if evidence_to_create:
        EndpointEvidence.objects.bulk_create(evidence_to_create)


def reverse_backfill(apps, schema_editor):
    EndpointEvidence = apps.get_model('scanner', 'EndpointEvidence')
    EndpointEvidence.objects.filter(notes__contains='Safely backfilled').delete()


class Migration(migrations.Migration):

    dependencies = [
        ('scanner', '0011_riskassessment_bayesian_log_odds_and_more'),
    ]

    operations = [
        migrations.RunPython(backfill_evidence, reverse_backfill),
    ]

