"""Verified parent-child join for the crAPI workshop contact-mechanic callback.

`POST /workshop/api/merchant/contact_mechanic` makes the workshop call
`GET /workshop/api/mechanic/receive_report?<payload>` synchronously. The callback
forwards the caller's Authorization header (so it resolves to the same entity) but
carries its own request ID, so the ID cannot join it to the parent.

A callback is attributed to a ledger parent only when ALL hold:
  1. same entity and the callback is a GET of the receive_report route;
  2. its query parameters are exactly the parent's creation payload (str() encoded,
     as python-requests does) - no missing, extra or repeated keys;
  3. the callback happened inside the parent's request interval (+ clock tolerance),
     which is necessary because the parent blocks until the callback returns;
  4. exactly one ledger parent satisfies 1-3.
Timestamp proximity alone never attributes a callback. Anything ambiguous or
unmatched stays unknown; nothing is guessed. Payload uniqueness (a per-creation
nonce in `problem_details`, added by the v4 collector) is what makes 4 hold when one
actor creates several reports with otherwise identical fields.
"""
from collections import defaultdict
import math
from urllib.parse import parse_qsl, urlsplit

CREATE_PATH = '/workshop/api/merchant/contact_mechanic'
CALLBACK_PATH = '/workshop/api/mechanic/receive_report'
DEFAULT_TOLERANCE_SECONDS = 2.0


def is_callback_route(path):
    return urlsplit(path or '').path == CALLBACK_PATH


def callback_params(path):
    """Query parameters of a receive_report path, or None if not that route / repeated keys."""
    parts = urlsplit(path or '')
    if parts.path != CALLBACK_PATH:
        return None
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    params = dict(pairs)
    return params if len(params) == len(pairs) else None


def expected_params(payload):
    """How the workshop serialises a creation payload into callback query parameters."""
    if not isinstance(payload, dict) or not payload:
        return None
    out = {}
    for key, value in payload.items():
        if value is None or isinstance(value, (dict, list, tuple)):
            return None
        out[str(key)] = str(value)
    return out


def _key(entity, params):
    return entity, tuple(sorted(params.items()))


class Correlator:
    """Resolves callback events against ledger creation rows only (no event history needed)."""

    def __init__(self, rows, tolerance=DEFAULT_TOLERANCE_SECONDS):
        if isinstance(tolerance, bool):
            raise ValueError('Clock tolerance must be finite and nonnegative')
        self.tolerance = float(tolerance)
        if not math.isfinite(self.tolerance) or self.tolerance < 0:
            raise ValueError('Clock tolerance must be finite and nonnegative')
        self.parents = defaultdict(list)
        for row in rows:
            if row.get('method') != 'POST' or row.get('path') != CREATE_PATH:
                continue
            if row.get('http_code') != 200 or row.get('curl_exit', 0) != 0:
                continue
            params = expected_params(row.get('creation_payload'))
            if params is None or not all(isinstance(row.get(k), (int, float))
                    and not isinstance(row[k], bool) and math.isfinite(row[k]) for k in ('start', 'end')):
                continue
            if row['end'] < row['start']:
                continue
            self.parents[_key(row['entity'], params)].append(row)

    def resolve(self, event):
        """(parent_row | None, status) with status verified | ambiguous | unmatched | not_callback."""
        if event.get('method') != 'GET':
            return None, 'not_callback'
        if not is_callback_route(event.get('path')):
            return None, 'not_callback'
        params = callback_params(event.get('path'))
        if params is None:      # repeated query keys: malformed, never attributed
            return None, 'unmatched'
        ts = event.get('ts')
        if not isinstance(ts, (int, float)) or isinstance(ts, bool) or not math.isfinite(ts):
            return None, 'unmatched'
        candidates = [p for p in self.parents.get(_key(event.get('entity'), params), [])
                      if p['start'] - self.tolerance <= ts <= p['end'] + self.tolerance]
        if len(candidates) == 1:
            return candidates[0], 'verified'
        return None, 'ambiguous' if candidates else 'unmatched'


def audit(rows, events, tolerance=DEFAULT_TOLERANCE_SECONDS):
    """Dataset-level check that every creation has its callback and every callback has a parent."""
    correlator = Correlator(rows, tolerance)
    by_request = defaultdict(list)
    anonymous = 0
    for event in events:
        if not is_callback_route(event.get('path')) or event.get('method') != 'GET':
            continue
        if event.get('req_id'):
            by_request[event['req_id']].append(event)
        else:
            anonymous += 1
    mapping, children, unmatched, ambiguous = {}, defaultdict(list), [], []
    for req_id, group in by_request.items():
        observations = [correlator.resolve(event) for event in group]
        parent_ids = {p['request_id'] for p, status in observations if status == 'verified'}
        if all(status == 'verified' for _, status in observations) and len(parent_ids) == 1:
            parent = observations[0][0]
            mapping[req_id] = parent['request_id']
            children[parent['request_id']].append(req_id)
        elif len(parent_ids) > 1 or any(status == 'ambiguous' for _, status in observations):
            ambiguous.append(req_id)
        else:
            unmatched.append(req_id)
    problems = []
    parents = [p for group in correlator.parents.values() for p in group]
    for parent in parents:
        payload = parent['creation_payload']
        repeats = payload.get('number_of_repeats', 1) if payload.get('repeat_request_if_failed') else 0
        count = len(children.get(parent['request_id'], []))
        if count == 0:
            problems.append('creation without observed callback: ' + str(parent['request_id']))
        elif count > 1 + (repeats if isinstance(repeats, int) and repeats > 0 else 0):
            problems.append('more callbacks than the creation allows: ' + str(parent['request_id']))
    if ambiguous:
        problems.append('ambiguous callback attribution: %d' % len(ambiguous))
    if unmatched:
        problems.append('callback without a verified ledger parent: %d' % len(unmatched))
    if anonymous:
        problems.append('callback events without request ID: %d' % anonymous)
    return dict(passed=not problems, problems=problems, parents=len(parents),
                verified_callbacks=len(mapping), ambiguous=sorted(ambiguous), unmatched=sorted(unmatched),
                parent_of=mapping, tolerance_seconds=correlator.tolerance,
                method='same entity + exact creation payload + inside parent interval + unique parent',
                limits='Content and interval join, not distributed tracing; the workshop does not '
                       'propagate trace headers. Unmatched callbacks stay unknown and are never '
                       'attributed by timestamp proximity.')
