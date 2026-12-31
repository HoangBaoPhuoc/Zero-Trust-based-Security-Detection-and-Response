"""Authorization rule for BOLA (replaces the history heuristic 'new user-object pair on an already-opened object').
Question answered per request: does this user have a right on this object?
  owner(object) == user            -> ALLOW   (positive proof: the owner)
  (object, user) in grants         -> ALLOW   (positive proof: an explicit share)
  owner known and != user, no grant-> ALERT   (the application's own rule says no)
  owner unknown                    -> UNKNOWN (no proof either way: hand to ML, never skip)
A window is skipped only if EVERY object request in it is ALLOW. First access, popularity and history play no role."""
ALLOW, ALERT, UNKNOWN = 'allow', 'alert', 'unknown'

def decide(user, obj, verdict, grants=frozenset()):
    """verdict is the authoritative ownership answer for (user, obj): 'owner', 'foreign' or anything else = unknown."""
    if verdict == 'owner' or (obj, user) in grants:
        return ALLOW
    if verdict == 'foreign':
        return ALERT
    return UNKNOWN

def window(decisions):
    """Combine the request decisions of one window. ALERT wins, then UNKNOWN; empty or all-ALLOW is skipped."""
    ds = set(decisions)
    return ALERT if ALERT in ds else UNKNOWN if UNKNOWN in ds else ALLOW

if __name__ == '__main__':
    g = {('post:7', 'bob')}
    assert decide('al', 'post:7', 'owner', g) == ALLOW
    assert decide('bob', 'post:7', 'foreign', g) == ALLOW          # shared with bob
    assert decide('cy', 'post:7', 'foreign', g) == ALERT           # not shared with cy
    assert decide('bob', 'post:7', 'foreign', frozenset()) == ALERT  # share revoked
    assert decide('al', 'post:9', None, g) == UNKNOWN              # owner not known: not a free pass
    assert window([ALLOW, ALLOW]) == ALLOW and window([ALLOW, UNKNOWN]) == UNKNOWN and window([ALLOW, UNKNOWN, ALERT]) == ALERT
    print('authz_rule tests OK')
