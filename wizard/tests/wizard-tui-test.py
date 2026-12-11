#!/usr/bin/env python3
"""Exercise the real Textual UI with a fake host engine."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from omarchy_utils.catalog import OPTIONS, PRESETS
from omarchy_utils.engine import Engine, Status
from omarchy_utils.tui import Review, Wizard
from textual.widgets import Button, Input, Select, SelectionList


class FakeEngine:
    def __init__(self):
        self.calls = []
        self.applied = set()

    def statuses(self, configs=None):
        return [
            Status(
                o.id,
                "applied" if o.id in self.applied else "missing",
                ["Fixture state; no host changes."],
            )
            for o in OPTIONS
        ]

    def plan(self, features, configs=None, interactive=False, undo=False):
        engine = Engine()
        engine.status = lambda feature, *a: Status(
            feature, "missing", ["Fixture state."]
        )
        return engine.plan(features, configs, interactive, undo=undo)

    def undo(self, features, configs=None, **kw):
        return self.apply(features, configs, **kw)

    def apply(self, features, configs=None, **kw):
        self.calls.append((features, configs, kw))
        self.applied.update(features)
        return {"ok": True, "results": [], "errors": []}


class PilotTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import asyncio

        asyncio.get_running_loop().set_debug(False)

    async def test_search_selection_persistence_and_review_cancel(self):
        engine = FakeEngine()
        app = Wizard(engine)
        async with app.run_test(size=(140, 46)) as pilot:
            await pilot.pause()
            w = app.query_one("#options", SelectionList)
            w.focus()
            await pilot.press("space")
            await pilot.pause()
            self.assertEqual(app.selected, {"dock"})
            app.query_one("#search", Input).value = "Neovim"
            await pilot.pause()
            self.assertEqual([o.id for o in app.visible_options], ["nvim"])
            w.focus()
            await pilot.press("space")
            await pilot.pause()
            self.assertEqual(app.selected, {"dock", "nvim"})
            app.query_one("#search", Input).value = ""
            await pilot.pause()
            self.assertEqual(app.selected, {"dock", "nvim"})
            self.assertEqual(set(w.selected), app.selected)
            await pilot.click("#review")
            await pilot.pause()
            self.assertIsInstance(app.screen, Review)
            await pilot.click("#back")
            await pilot.pause()
            self.assertEqual(engine.calls, [])

    async def test_forms_invalid_review_and_valid_confirmation(self):
        engine = FakeEngine()
        app = Wizard(engine)
        async with app.run_test(size=(120, 42)) as pilot:
            await pilot.pause()
            app.query_one("#search", Input).value = "static network"
            await pilot.pause()
            self.assertEqual(app.inspected, "network")
            w = app.query_one("#options", SelectionList)
            w.focus()
            await pilot.press("space")
            await pilot.click("#review")
            await pilot.pause()
            self.assertTrue(app.screen.query_one("#confirm", Button).disabled)
            await pilot.press("escape")
            await pilot.pause()
            for name, value in [
                ("interface", "eth0"),
                ("address", "192.0.2.4/24"),
                ("gateway", "192.0.2.1"),
            ]:
                app.query_one("#param-" + name, Input).value = value
            await pilot.pause()
            self.assertEqual(app.configs["network"]["gateway"], "192.0.2.1")
            await pilot.click("#review")
            await pilot.pause()
            self.assertFalse(app.screen.query_one("#confirm", Button).disabled)
            # Test the confirmation handoff without suspending a headless driver.
            confirmed = []
            app.apply_selected = lambda features: confirmed.extend(features)
            await pilot.click("#confirm")
            await pilot.pause()
            self.assertEqual(confirmed, ["network"])
            self.assertEqual(engine.calls, [])

    async def test_refresh_and_rapid_navigation_preserve_parameter_edits(self):
        app = Wizard(FakeEngine())
        async with app.run_test(size=(120, 42)) as pilot:
            await pilot.pause()
            app.query_one("#search", Input).value = "static network"
            await pilot.pause()
            app.query_one("#param-interface", Input).value = "eth7"
            await pilot.pause()
            for _ in range(3):
                app.refresh_status()
            await pilot.pause()
            self.assertEqual(app.query_one("#param-interface", Input).value, "eth7")
            self.assertEqual(len(app.query("#param-interface")), 1)
            app.query_one("#search", Input).value = ""
            await pilot.pause()
            app.query_one("#options", SelectionList).focus()
            await pilot.press("down", "down", "down", "up", "up")
            await pilot.pause()
            self.assertIn(app.inspected, [o.id for o in app.visible_options])

    async def test_filter_group_and_presets_survive_refresh(self):
        app = Wizard(FakeEngine())
        async with app.run_test(size=(140, 46)) as pilot:
            await pilot.pause()
            await pilot.click("#desktop-preset")
            await pilot.pause()
            self.assertEqual(app.selected, set(PRESETS["desktop"]))
            app.query_one("#group", Select).value = "Unattended Server"
            await pilot.pause()
            self.assertTrue(
                all(o.section == "Unattended Server" for o in app.visible_options)
            )
            app.refresh_status()
            await pilot.pause()
            self.assertEqual(app.selected, set(PRESETS["desktop"]))
            app.query_one("#group", Select).value = "All"
            await pilot.pause()
            self.assertEqual(
                set(app.query_one("#options", SelectionList).selected), app.selected
            )

    async def test_sections_filter_fits_and_undo_requires_review(self):
        app = Wizard(FakeEngine())
        async with app.run_test(size=(100, 36)) as pilot:
            await pilot.pause()
            listing = app.query_one("#options", SelectionList)
            headers = [
                listing.get_option_at_index(i).value
                for i in range(listing.option_count)
                if listing.get_option_at_index(i).disabled
            ]
            self.assertEqual(
                headers, ["section:UX Refinements", "section:Unattended Server"]
            )
            select = app.query_one("#group", Select)
            self.assertEqual(select.region.height, 3)
            current = select.query_one("SelectCurrent")
            self.assertGreaterEqual(current.region.y, select.region.y)
            self.assertLessEqual(current.region.bottom, select.region.bottom)
            listing.focus()
            await pilot.press("space")
            await pilot.pause()
            undo_button = app.query_one("#undo", Button)
            self.assertNotEqual(undo_button.styles.color, undo_button.styles.background)
            await pilot.click("#undo")
            await pilot.pause()
            self.assertIsInstance(app.screen, Review)
            self.assertEqual(app.screen.plan["action"], "undo")
            await pilot.click("#back")
            await pilot.pause()
            self.assertEqual(app.engine.calls, [])

    async def test_narrow_layout_has_visible_actions_and_scrollable_forms(self):
        app = Wizard(FakeEngine())
        async with app.run_test(size=(80, 32)) as pilot:
            await pilot.pause()
            self.assertTrue(app.screen.has_class("compact"))
            self.assertEqual(app.query_one("#main").styles.layout.name, "vertical")
            self.assertFalse(app.query_one("#presets").display)
            button = app.query_one("#review", Button)
            self.assertTrue(0 <= button.region.y < 32)
            await pilot.click("#review")
            app.query_one("#search", Input).value = "automatic disk"
            await pilot.pause()
            self.assertEqual(app.inspected, "disk-unlock")
            self.assertTrue(app.query_one("#parameters").children)
            details = app.query_one("#details")
            details.scroll_end(animate=False)
            await pilot.pause()
            self.assertGreater(details.max_scroll_y, 0)


if __name__ == "__main__":
    unittest.main()
