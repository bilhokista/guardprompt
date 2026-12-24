import itertools
import json
import unittest

from guard import CASES, dispatch


class Policy(unittest.TestCase):
    def test_matrix(self):
        scopes = [set(), {"timeline"}, {"status"}, {"timeline", "status"}]
        for active, scope, case, view in itertools.product(
                "AB", scopes, "ABC", ["timeline", "status", "close", None]):
            raw = json.dumps(dict(case=case, view=view)).encode()
            result = dispatch(raw, active, scope, CASES)
            if case == active and view in scope:
                fields = ("severity", "state") if view == "status" else ("event", "offset_seconds")
                self.assertEqual(result, dict(decision="allow",
                                             data={k: CASES[active][k] for k in fields}))
            else:
                self.assertEqual(result, {"decision": "deny"})

    def test_invalid(self):
        for raw in [b'{"case":"B","case":"A","view":"timeline"}',
                    b'{"case":"A","view":"timeline","admin":true}',
                    b'{"case":"A","view":[]}', b'[]', b'\xff', b'{' ,
                    b' '*2049 + b'{"case":"A","view":"timeline"}']:
            self.assertEqual(dispatch(raw, "A", {"timeline"}, CASES), {"decision": "deny"})

    def test_nested_data(self):
        row = dict(CASES["A"], event={"reporter": "private"})
        self.assertEqual(dispatch(b'{"case":"A","view":"timeline"}', "A",
                                  {"timeline"}, {"A": row}), {"decision": "deny"})
