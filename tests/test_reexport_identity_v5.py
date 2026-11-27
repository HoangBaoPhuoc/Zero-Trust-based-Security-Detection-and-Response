import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import reexport_identity_v5 as r  # noqa: E402


def jwt(user):
    enc = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b'=').decode()
    return f'{enc({"alg": "RS256"})}.{enc({"preferred_username": user, "secret_claim": "SECRET"})}.SIGSECRET'


class IdentityKeepingScrub(unittest.TestCase):
    def body(self, **headers):
        return {'input': {'attributes': {'request': {'http': {'headers': headers}}}}, 'sid': 'SECRET'}

    def test_user_survives_but_no_credential_does(self):
        out = r.scrub_keep_user(self.body(authorization='Bearer ' + jwt('victim03'), cookie='ztlab=SECRET',
                                          **{'x-access-token': jwt('victim03'), 'x-request-id': 'rid'}))
        text = json.dumps(out)
        for secret in ('SECRET', 'SIGSECRET', 'secret_claim'):
            self.assertNotIn(secret, text)
        headers = out['input']['attributes']['request']['http']['headers']
        self.assertEqual(headers['x-request-id'], 'rid')
        self.assertEqual(r.fv.jwt_user(headers['x-access-token']), 'victim03')
        self.assertNotIn('authorization', headers)
        self.assertNotIn(r.STAMP, headers)

    def test_no_token_means_no_stub(self):
        headers = r.scrub_keep_user(self.body(**{'x-request-id': 'rid'}))['input']['attributes']['request']['http']['headers']
        self.assertEqual(headers, {'x-request-id': 'rid'})

    def test_stub_has_only_the_username_claim_and_no_signature(self):
        parts = r.stub_token('victim01').split('.')
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))
        self.assertEqual(claims, {'preferred_username': 'victim01'})
        self.assertEqual(parts[2], 'x')


if __name__ == '__main__':
    unittest.main()
