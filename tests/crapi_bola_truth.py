#!/usr/bin/env python3
"""Verify a vehicle disclosure against the exact community-discovered target.

This is a legacy scenario smoke check, not the v5 ownership/role/trace dataset gate.
"""
import json
import sys
from verified_bola_collector import classify_response


def vehicle_disclosed(code,body,vehicle_id,owner_email,actor_email):
    if not owner_email or owner_email==actor_email:
        return False
    return classify_response('vehicle_location','actor','owner',
                             dict(vehicle_id=vehicle_id,email=owner_email),code,body)=='attack'


if __name__=='__main__':
    try:
        body=json.load(sys.stdin)
        valid=vehicle_disclosed(int(sys.argv[1]),body,*sys.argv[2:5])
    except (ValueError,TypeError,KeyError):
        valid=False
    raise SystemExit(0 if valid else 1)
