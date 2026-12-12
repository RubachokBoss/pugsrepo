"""DAST success must include valid authenticated write baselines, not just GET/400."""

import json
import unittest

from dast import coverage_sufficient, prepare_plan


class DastCoverageTests(unittest.TestCase):
    def coverage(self, actor):
        notes="403" if actor in ("A","B") else "200"
        note_write="403" if actor in ("A","B") else "201"
        return {"actor":actor,"requests":{key:1 for key in (
            "GET /api/v1/tickets 200","GET /api/v1/tickets/{id} 200",
            "GET /api/v1/tickets/{id}/messages 200","POST /api/v1/tickets/{id}/messages 201",
            "GET /api/v1/tickets/{id}/notes "+notes,"POST /api/v1/tickets/{id}/notes "+note_write)}}

    def test_all_roles_require_their_own_baselines(self):
        for actor in ("A","B","S1","S2"):
            with self.subTest(actor=actor):self.assertTrue(coverage_sufficient(actor,self.coverage(actor)))
        self.assertFalse(coverage_sufficient("A",self.coverage("B")))

    def test_get_only_and_invalid_writes_are_not_auth_coverage(self):
        for actor in ("A","B","S1","S2"):
            observed=self.coverage(actor)
            observed["requests"].pop("POST /api/v1/tickets/{id}/messages 201")
            observed["requests"]["POST /api/v1/tickets/{id}/messages 400"]=18
            self.assertFalse(coverage_sufficient(actor,observed))

    def test_specialists_must_reach_internal_writes(self):
        observed=self.coverage("S1")
        observed["requests"].pop("POST /api/v1/tickets/{id}/notes 201")
        self.assertFalse(coverage_sufficient("S1",observed))

    def test_public_pass_is_not_authenticated(self):
        self.assertTrue(coverage_sufficient("public",{"actor":"public","requests":{"GET /api/v1/tickets 401":1}}))
        self.assertFalse(coverage_sufficient("A",{"actor":"A","requests":{"GET /api/v1/tickets 401":1}}))

    def test_plan_has_valid_write_seeds_and_no_invented_cursor(self):
        fixture={"id":"00000000-0000-4000-8000-000000000001","revision":2}
        for actor in ("A","B","S1","S2"):
            plan={"jobs":[{"type":"requestor","requests":[]}]}
            plan=prepare_plan(plan,actor,fixture)
            writes=[r for r in plan["jobs"][0]["requests"] if r["method"]=="POST"]
            self.assertEqual(len(writes),2)
            self.assertEqual(writes[0]["responseCode"],201)
            self.assertEqual(writes[1]["responseCode"],403 if actor in ("A","B") else 201)
            for request in writes:
                self.assertEqual(json.loads(request["data"])["public_revision"],2)
                self.assertIn("Content-Type: application/json",request["headers"])
            for request in plan["jobs"][0]["requests"]:
                self.assertNotIn("?",request["url"])
                if request["url"].endswith(("/messages","/notes")):
                    self.assertIn(fixture["id"],request["url"])


if __name__=="__main__":unittest.main()
