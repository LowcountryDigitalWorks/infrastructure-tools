"""Unit tests for dry-run Stage 3 surface contracts."""
from __future__ import annotations

import unittest

from relay import RelayError
from surface_contracts import (
    ADMITTED_DRY_RUN_SURFACES,
    run_all_surface_contracts,
    run_surface_dry_run_contract,
)


class SurfaceContractsTests(unittest.TestCase):
    def test_all_five_surfaces_pass_dry_run_contracts(self) -> None:
        results = run_all_surface_contracts()
        self.assertEqual(tuple(results.keys()), ADMITTED_DRY_RUN_SURFACES)
        for pid, report in results.items():
            self.assertTrue(report["all_passed"], msg=f"{pid} failed: {report['checks']}")

    def test_unknown_surface_rejected(self) -> None:
        with self.assertRaises(RelayError) as ctx:
            run_surface_dry_run_contract("unregistered-bot")
        self.assertEqual(ctx.exception.code, "UNKNOWN_SURFACE")


if __name__ == "__main__":
    unittest.main()
