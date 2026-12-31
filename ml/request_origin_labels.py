"""Version 4 window labels: request origin, never exploitation outcome.

A known attack request makes the window positive even with benign/unknown context.
Unknown-only/background windows remain excluded. Child calls (the workshop
receive_report callback) inherit their parent's context only through the verified
content+interval join in callback_correlation; timestamps alone never attribute them.
"""
from collections import Counter
import callback_correlation as callbacks
import matched_features_v2 as legacy


class RequestLabels:
    def __init__(self, rows):
        self.records=legacy.verified_records(rows)
        self.reasons=Counter()
        self.callbacks=callbacks.Correlator(rows)
        for row in rows:
            if row.get('phase')=='measurement':
                if row.get('label_contract')!='request-origin-v4' or row.get('origin_label')!=row.get('verified_label'):
                    raise ValueError('Version 4 request-origin contract required')

    def label(self, entity, start, end, events, unused):
        known=[];unknown=False;excluded=False
        for event in events:
            if event['stream']!='envoy':continue
            row=self.records.get(event.get('req_id'))
            if not row:
                parent,status=self.callbacks.resolve(event)
                if status=='verified' and parent['entity']==entity and parent.get('phase')!='measurement':
                    # Child of a non-scored ledger request: inherits the parent's context, never scored itself.
                    self.reasons['verified_child_callback']+=1
                    known.append(dict(parent,request_id=event.get('req_id'),child_of=parent['request_id']))
                    excluded |= parent.get('phase') in ('setup','precondition') or bool(parent.get('exclude_from_evaluation'))
                    continue
                self.reasons['child_of_scored_request_unsupported' if status=='verified' else
                             'unlisted_http_request' if status=='not_callback' else 'callback_'+status]+=1
                unknown=True;continue
            if row['entity']!=entity or row.get('method')!=event.get('method') or row.get('path')!=event.get('path'):
                unknown=True;continue
            known.append(row)
            excluded |= row['phase'] in ('setup','precondition') or bool(row.get('exclude_from_evaluation'))
        attacks=[r for r in known if r.get('phase')=='measurement' and r.get('origin_label')=='attack']
        scored=[r for r in known if r.get('phase')=='measurement']
        if len({r['episode_id'] for r in scored})>1:
            self.reasons['multiple_scored_episodes_in_window']+=1
        if attacks:
            if excluded: self.reasons['attack_window_with_excluded_context']+=1
            if unknown: self.reasons['attack_window_with_unknown_context']+=1
            selected=attacks[0]
            return 'attack',dict(run_id=selected['episode_id'],scenario='bola',variant_group=selected['variant_group'])
        if unknown or excluded or not known or any(r.get('verified_label')!='benign' for r in known):
            self.reasons['unverified_background_or_excluded_context']+=1
            return 'attack_idle',None
        selected=scored[0] if scored else None
        return 'benign',(dict(run_id=selected['episode_id'],scenario='',variant_group=selected['variant_group']) if selected else None)
