"""Run inside the incident-analyzer image: python /checks.py."""
import asyncio
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,'/app')
import main
from pydantic import ValidationError


class Client:
    payload={}
    def __init__(self,**kwargs):pass
    async def __aenter__(self):return self
    async def __aexit__(self,*args):pass
    async def get(self,*args,**kwargs):return self
    def raise_for_status(self):pass
    def json(self):return self.payload


class ServiceTests(unittest.TestCase):
    def test_invalid_interval_and_naive_timestamp_are_rejected(self):
        for fields in [dict(window_start=1),dict(window_start=20,window_end=10),
                       dict(ts='invalid'),dict(ts='2026-11-16T00:00:00')]:
            with self.assertRaises(ValidationError):main.GenericAlert(**fields)

    def test_saturation_retains_lines_as_partial_not_complete(self):
        Client.payload={'status':'success','data':{'resultType':'streams','result':[{'values':[['1','a'],['2','b']]}]}}
        with patch.object(main.httpx,'AsyncClient',Client):
            with self.assertRaises(main.EvidenceTruncated) as raised:
                asyncio.run(main._loki_range('{}',0,100,2))
        self.assertEqual(raised.exception.lines,['a','b'])

    def test_loki_json_error_and_warnings_cannot_become_empty_success(self):
        for payload in [{'status':'error'},{'status':'success','warnings':['partial'],'data':{'resultType':'streams','result':[]}}]:
            Client.payload=payload
            with patch.object(main.httpx,'AsyncClient',Client):
                with self.assertRaises(ValueError):asyncio.run(main._loki_range('{}',0,100,2))


if __name__=='__main__':unittest.main()
