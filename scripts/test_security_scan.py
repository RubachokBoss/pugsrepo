"""Regression tests for narrowly scoped Gitleaks false-positive proofs."""

import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import security_scan


class FalsePositiveProofTests(unittest.TestCase):
    def finding(self, rule="sourcegraph-access-token", line=1, **values):
        return {"RuleID": rule, "File": "docs/evidence/after/verify/run-info.json",
                "StartLine": line, "EndLine": line, "Fingerprint": "synthetic-fingerprint",
                **values}

    def public_url(self, url, **values):
        raw=json.dumps({"url":url},indent=2).encode()
        return security_scan.false_positive_proof(self.finding(line=2,**values),raw,lambda name:None)

    def manifest(self, source=b"synthetic source\n", name="internal/auth/password.go", checksum=None, **extra):
        checksum=checksum or hashlib.sha256(source).hexdigest()
        document={"source_sha256":{name:checksum},**extra}
        raw=json.dumps(document,indent=2).encode()
        return raw,checksum

    def test_exact_public_fix_urls(self):
        for prefix in ("https://go.googlesource.com/go/+/",
                       "https://github.com/jackc/pgx/commit/",
                       "https://github.com/golang/crypto/commit/"):
            with self.subTest(prefix=prefix):
                proof=self.public_url(prefix+"a"*40)
                self.assertIsNotNone(proof)
                self.assertEqual(proof["fingerprint"],"synthetic-fingerprint")

    def test_other_urls_and_extra_payloads_stay_findings(self):
        valid="https://github.com/golang/crypto/commit/"+"a"*40
        for url in (valid+"?token=synthetic",valid+"#fragment",valid+"/extra",
                    valid.replace("github.com","github.com.example"),
                    valid.replace("github.com","user@github.com"),
                    valid.replace("golang/crypto","other/project"),valid[:-1]):
            with self.subTest(url=url):self.assertIsNone(self.public_url(url))
        raw=json.dumps({"url":valid,"token":"synthetic-value"}).encode()
        self.assertIsNone(security_scan.false_positive_proof(self.finding(),raw,lambda name:None))

    def test_source_hash_requires_matching_source_bytes(self):
        source=b"synthetic source\n";raw,checksum=self.manifest(source)
        finding=self.finding("generic-api-key",line=3)
        proof=security_scan.false_positive_proof(finding,raw,lambda name:source)
        self.assertEqual(proof["referenced_source"],"internal/auth/password.go")
        self.assertEqual(proof["referenced_sha256"],checksum)
        self.assertEqual(proof["source_sha256"],hashlib.sha256(raw).hexdigest())
        for different in (b"different source",None):
            self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:different))

    def test_arbitrary_hash_like_secrets_are_not_exempt(self):
        value=hashlib.sha256(b"synthetic source").hexdigest()
        raw=json.dumps({"api_key":value},indent=2).encode()
        self.assertIsNone(security_scan.false_positive_proof(
            self.finding("generic-api-key",line=2),raw,lambda name:b"synthetic source"))
        raw,_=self.manifest(checksum="a"*64)
        self.assertIsNone(security_scan.false_positive_proof(
            self.finding("generic-api-key",line=3),raw,lambda name:b"synthetic source"))

    def test_hash_exemptions_are_restricted_to_evidence_manifests(self):
        raw,_=self.manifest()
        for filename in ("config.json","run-info.json","docs/other/run-info.json",
                         "../docs/evidence/run-info.json","/docs/evidence/run-info.json"):
            with self.subTest(filename=filename):
                self.assertIsNone(security_scan.false_positive_proof(
                    self.finding("generic-api-key",line=3,File=filename),raw,lambda name:b"synthetic source\n"))

    def test_archived_manifest_hash_still_requires_matching_source(self):
        source=b"historical source\n";raw,_=self.manifest(source)
        finding=self.finding("generic-api-key",line=3,File="docs/evidence/before/dast-coverage/manifest.json")
        self.assertIsNotNone(security_scan.false_positive_proof(finding,raw,lambda name:source))
        self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:b"changed"))
        finding["File"]="docs/other/manifest.json"
        self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:source))

    def commit_report(self, **overrides):
        item={"RuleID":"generic-api-key","File":"docs/evidence/after/verify/run-info.json",
              "Secret":"REDACTED","Commit":"a"*40,**overrides}
        raw=json.dumps([item],indent=2).encode()
        line=next(i for i,text in enumerate(raw.decode().splitlines(),1) if '"Commit":' in text)
        finding=self.finding(line=line,File="docs/evidence/after/security/gitleaks-history-initial.json")
        return raw,finding

    def test_report_commit_metadata_requires_an_existing_commit(self):
        raw,finding=self.commit_report()
        checked=[]
        def exists(commit):
            checked.append(commit);return True
        proof=security_scan.false_positive_proof(finding,raw,lambda name:None,exists)
        self.assertIsNotNone(proof)
        self.assertEqual(checked,["a"*40])
        self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:None,lambda commit:False))
        self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:None))

    def test_arbitrary_commit_like_values_and_unredacted_reports_remain_findings(self):
        for overrides in ({"Secret":"synthetic-unredacted"},{"RuleID":"other-rule"},
                          {"File":"../outside"},{"Commit":"a"*40+"?token=synthetic"}):
            raw,finding=self.commit_report(**overrides)
            self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:None,lambda commit:True))
        raw,finding=self.commit_report()
        for filename in ("config.json","docs/evidence/custom.json","docs/evidence/gitleaks-history-decisions.json"):
            finding["File"]=filename
            self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:None,lambda commit:True))
        raw=json.dumps({"Commit":"a"*40},indent=2).encode()
        finding=self.finding(line=2,File="docs/evidence/after/security/gitleaks-history.json")
        self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:None,lambda commit:True))

    def test_unsafe_source_paths_are_not_read(self):
        for name in (".","../secret","/absolute","internal/../secret","internal\\secret"):
            with self.subTest(name=name):
                raw,_=self.manifest(name=name)
                def forbidden(path):
                    self.fail("unsafe path reached source reader")
                self.assertIsNone(security_scan.false_positive_proof(
                    self.finding("generic-api-key",line=3),raw,forbidden))

    def test_malformed_findings_remain_unhandled(self):
        raw,_=self.manifest()
        for values in ({"StartLine":0,"EndLine":0},{"StartLine":99,"EndLine":99},
                       {"EndLine":4},{"StartLine":True},{"Fingerprint":""},
                       {"Fingerprint":"first\nsecond"},{"RuleID":"other-rule"}):
            with self.subTest(values=values):
                finding=self.finding("generic-api-key",line=3,**values)
                self.assertIsNone(security_scan.false_positive_proof(finding,raw,lambda name:b"synthetic source\n"))
        self.assertIsNone(security_scan.false_positive_proof(
            self.finding("generic-api-key"),b"\xff",lambda name:None))


class RetestTests(unittest.TestCase):
    def test_reviewed_proof_is_bound_to_fingerprint_file_rule_and_bytes(self):
        raw=b'{"source_sha256":{"security/check.js":"synthetic-digest"}}\n'
        finding={"Fingerprint":"exact-historical-signal","RuleID":"generic-api-key",
                 "File":"docs/evidence/before/manifest.json","StartLine":1,"EndLine":1}
        decision={"fingerprint":finding["Fingerprint"],"rule":finding["RuleID"],"file":finding["File"],
                  "file_sha256":hashlib.sha256(raw).hexdigest(),
                  "line_sha256":hashlib.sha256(raw.rstrip(b'\n')).hexdigest(),"reason":"Exact historical checksum review"}
        self.assertTrue(security_scan.reviewed_proof(finding,raw,[decision])["reviewed"])
        self.assertIsNone(security_scan.reviewed_proof(finding,raw+b' ',[decision]))
        for field,value in (("Fingerprint","another-commit"),("RuleID","other-rule"),("File","config.json"),
                            ("StartLine",0),("EndLine",2)):
            self.assertIsNone(security_scan.reviewed_proof({**finding,field:value},raw,[decision]))
        for field in ("file_sha256","line_sha256","reason"):
            self.assertIsNone(security_scan.reviewed_proof(finding,raw,[{**decision,field:""}]))

    def test_hash_proof_reads_the_scanned_commit_not_the_working_tree(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();directory=root/"reports";directory.mkdir()
            (root/".local").mkdir()
            name="internal/auth/password.go";historical=b"historical source\n"
            current=root/name;current.parent.mkdir(parents=True);current.write_bytes(b"changed source\n")
            filename="docs/evidence/after/verify/run-info.json";commit="a"*40
            manifest=json.dumps({"source_sha256":{name:hashlib.sha256(historical).hexdigest()}},indent=2).encode()
            finding={"RuleID":"generic-api-key","File":filename,"Commit":commit,
                     "StartLine":3,"EndLine":3,"Fingerprint":"historical-checksum"}
            report=directory/"gitleaks-history.json";report.write_text(json.dumps([finding]))
            scan=security_scan.Scans.__new__(security_scan.Scans);scan.directory=directory
            scan.run=SimpleNamespace(manifest={"steps":[{"status":"findings","report":report.name}]})

            def show(args,**kwargs):
                self.assertEqual(args[:2],["git","show"])
                return {commit+":"+filename:manifest,commit+":"+name:historical}[args[2]]

            def execute(label,args,result,cwd):
                result.write_text("[]")
                scan.run.manifest["steps"].append({"status":"passed","report":result.name})

            scan.execute=execute
            with patch.object(security_scan,"ROOT",root),patch.object(security_scan.subprocess,"check_output",side_effect=show):
                scan.public_reference_retest("gitleaks-history",["gitleaks"],report,root,root/"staging",root)
            decisions=json.loads((directory/"gitleaks-history-decisions.json").read_text())
            self.assertEqual(decisions[0]["referenced_sha256"],hashlib.sha256(historical).hexdigest())
            self.assertEqual(json.loads(report.read_text()),[])

    def test_original_and_proof_are_saved_and_other_findings_remain(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);staging=root/"staging";staging.mkdir()
            directory=root/"reports";directory.mkdir()
            source=staging/"advisory.json"
            source.write_text(json.dumps({"url":"https://github.com/golang/crypto/commit/"+"a"*40},indent=2))
            accepted={"RuleID":"sourcegraph-access-token","File":"advisory.json",
                      "StartLine":2,"EndLine":2,"Fingerprint":"accepted"}
            other={**accepted,"RuleID":"other-rule","Fingerprint":"keep"}
            report=directory/"gitleaks-tree.json"
            original=json.dumps([accepted,other]);report.write_text(original)
            scan=security_scan.Scans.__new__(security_scan.Scans)
            scan.directory=directory
            scan.run=SimpleNamespace(manifest={"steps":[{"status":"findings","report":report.name}]})

            def execute(label,args,result,cwd):
                self.assertEqual((root/".local/gitleaks-tree.ignore").read_text(),"accepted\n")
                result.write_text(json.dumps([other]))
                scan.run.manifest["steps"].append({"status":"findings","report":result.name})

            scan.execute=execute
            (root/".local").mkdir()
            with patch.object(security_scan,"ROOT",root):
                scan.public_reference_retest("gitleaks-tree",["gitleaks"],report,staging,staging,root)
            self.assertEqual((directory/"gitleaks-tree-initial.json").read_text(),original)
            self.assertEqual(json.loads(report.read_text()),[other])
            decisions=json.loads((directory/"gitleaks-tree-decisions.json").read_text())
            self.assertEqual([item["fingerprint"] for item in decisions],["accepted"])
            self.assertEqual(scan.run.manifest["steps"][0]["superseded_by"],"gitleaks-tree-retest")


if __name__=="__main__":
    unittest.main()
