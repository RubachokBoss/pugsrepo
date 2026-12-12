"""Regression checks for root-only inputs and fail-closed history coverage."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from product_scope import product_files, product_history


class ProductScopeTests(unittest.TestCase):
    def repository(self, root):
        subprocess.run(["git","init","-q",str(root)],check=True)
        subprocess.run(["git","config","user.email","fixture@example.invalid"],cwd=root,check=True)
        subprocess.run(["git","config","user.name","Synthetic fixture"],cwd=root,check=True)

    def commit(self, root, name):
        target=root/name
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text("synthetic fixture\n")
        subprocess.run(["git","add",name],cwd=root,check=True)
        subprocess.run(["git","commit","-qm","synthetic fixture"],cwd=root,check=True)

    def test_only_product_paths_are_selected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();self.repository(root)
            for name in ("cmd/server/main.go","docs/evidence/result.json","README.md","scratch/private.txt","NOTES.md"):
                target=root/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_text("synthetic\n")
            self.assertEqual({p.as_posix() for p in product_files(root)}, {"cmd/server/main.go","README.md"})
            self.assertIn(Path("docs/evidence/result.json"),product_files(root,include_evidence=True))

    def test_nonempty_product_history_is_recorded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();self.repository(root);self.commit(root,"README.md")
            history=product_history(root)
            self.assertEqual(history["scope"],".")
            self.assertEqual(history["scoped_commits"],1)
            self.assertFalse(history["shallow"])

    def test_unrelated_commits_do_not_count_as_product_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();self.repository(root);self.commit(root,"scratch/notes.txt")
            with self.assertRaisesRegex(ValueError,"non-empty"):
                product_history(root)

    def test_nested_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve();self.repository(root);self.commit(root,"README.md")
            nested=root/"cmd";nested.mkdir()
            with self.assertRaisesRegex(ValueError,"Git root"):
                product_history(nested)

    def test_shallow_history_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary).resolve()
            with patch("product_scope.subprocess.check_output",side_effect=[str(root)+"\n","true\n","1\n"]):
                with self.assertRaisesRegex(ValueError,"complete"):
                    product_history(root)


if __name__=="__main__":unittest.main()
