from unittest.mock import patch, Mock
from datetime import datetime, timedelta
import sqlite3
import json
import nvd
import pipeline

CPE = 'cpe:2.3:a:example:example:1.0:*:*:*:*:*:*:*'

def response(code):
    r = Mock(status_code=code, ok=code == 200)
    r.json.return_value = {'vulnerabilities': [], 'totalResults': 0}
    return r

def check(condition):
    if not condition:
        raise AssertionError('Test failed')

print('NVD HTTP 429 - Mock Testing (no real API requests)')
with patch('nvd.requests.get', side_effect=[response(429), response(200)]) as req, patch('nvd.time.sleep') as sleep:
    check(nvd.search_cves(CPE) == [])
    check(req.call_count == 2)
    check(sleep.call_args_list[0].args == (10,))
    print('PASS: Recovery after HTTP 429 (2 attempts)')

for stale in (False, True):
    with sqlite3.connect(':memory:') as conn:
        conn.row_factory = sqlite3.Row
        conn.execute('CREATE TABLE cve_cache (cpe_name TEXT PRIMARY KEY, data TEXT, fetched_at TEXT)')
        if stale:
            conn.execute('INSERT INTO cve_cache VALUES (?, ?, ?)', (CPE, json.dumps({'v': pipeline.CACHE_VERSION, 'cves': [{'id': 'MOCK-CVE'}], 'cpe_used': CPE}), (datetime.now()-timedelta(days=8)).isoformat()))
        with patch('nvd.requests.get', return_value=response(429)) as req, patch('nvd.time.sleep') as sleep:
            cves, source, _, _ = pipeline.get_cves_cached(conn, CPE)
            check(req.call_count == 4)
            check([c.args[0] for c in sleep.call_args_list] == [10,20,30,40])
            check(source == ('stale' if stale else 'failed'))
            check(cves == ([{'id': 'MOCK-CVE'}] if stale else None))
            print('PASS: Persistent HTTP 429; source =', source)
print('ALL 3 TESTS PASSED')
print('Note: delays were simulated; production database was not used.')
