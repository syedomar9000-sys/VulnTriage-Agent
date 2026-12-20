import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import create_app
from multi_scan import candidates, scan_native
from native_static_scan import native_findings


class NativeStaticTests(unittest.TestCase):
    def test_csharp_ignores_comments_strings_and_disabled_logging(self):
        source = (
            '// config.EnableSensitiveDataLogging();\n'
            'var text = @"config.EnableSensitiveDataLogging()";\n'
            'config.EnableSensitiveDataLogging(false);\n'
            'config.\n  EnableSensitiveDataLogging();\n'
        )
        matches = native_findings('C#', 'config.cs', source)
        self.assertEqual([(f['line'], f['column']) for f in matches], [(5, 2)])

    def test_cpp_ignores_comments_literals_preprocessor_and_unqualified_names(self):
        source = (
            '// std::strcpy(dst, src);\n'
            '#define COPY std::strcpy\n'
            'auto text = "std::strcpy(dst, src)";\n'
            'other::strcpy(dst, src);\n'
            'std:: /* explanation */ strcpy(dst, "draft");\n'
        )
        matches = native_findings('C++', 'copy.cpp', source)
        self.assertEqual([(f['line'], f['sink']) for f in matches], [(5, 'std::strcpy')])
        self.assertEqual(matches[0]['patch_strategies'], [])

    def test_unsupported_and_oversized_files_are_not_counted_as_checked(self):
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            (root / 'raw.cpp').write_text('auto s = R"(text)";')
            (root / 'large.cs').write_text(' ' * 24001)
            (root / 'plain.cs').write_text('int a = 1;')
            findings, coverage = scan_native(root, list(candidates(root)))
        self.assertEqual(findings, [])
        self.assertEqual(coverage['C++'], {'eligible': 1, 'scanned': 0})
        self.assertEqual(coverage['C#'], {'eligible': 2, 'scanned': 1})

    def test_existing_scan_reports_native_findings_and_coverage(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, {'VULNTRIAGE_LOCAL_MODEL': ''}):
            root = Path(folder).resolve()
            (root / 'logging.cs').write_text('config.EnableSensitiveDataLogging();')
            (root / 'copy.cpp').write_text('std::strcpy(buffer, "draft");')
            with TestClient(create_app(root)) as client:
                response = client.post('/api/scan', json={'repository': '.'})
                self.assertEqual(response.status_code, 201)
                report = response.json()['report']
        self.assertEqual(report['summary']['files_scanned'], 2)
        self.assertEqual(report['summary']['total_findings'], 2)
        self.assertEqual({f['cwe'] for f in report['findings']}, {'CWE-532', 'CWE-120'})
        self.assertTrue(all(not f['patch_strategies'] for f in report['findings']))
        self.assertEqual(report['coverage']['native']['C#']['scanned'], 1)
        self.assertEqual(report['coverage']['native']['C++']['scanned'], 1)
