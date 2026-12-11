"""Tokyo Night control room: discover, inspect, select, review and apply."""

from __future__ import annotations

import asyncio
import json
from typing import ClassVar

from rich.text import Text
from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Footer,
    Header,
    Input,
    Label,
    Select,
    SelectionList,
    Static,
)
from textual.widgets.selection_list import Selection

from .catalog import BY_ID, OPTIONS, PRESETS
from .engine import Engine

COLORS = {
    "applied": "#9ece6a",
    "partial": "#e0af68",
    "missing": "#737aa2",
    "unknown": "#bb9af7",
}
SYMBOLS = {"applied": "✓", "partial": "◐", "missing": "○", "unknown": "?"}


class Review(ModalScreen[bool]):
    DEFAULT_CSS = """
    Review { align: center middle; background: #000000 65%; }
    #review { width: 88%; max-width: 110; height: 86%; border: round #7aa2f7; background: #1a1b26; padding: 1 2; }
    #review-title { text-style: bold; color: #c0caf5; height: 2; }
    #review-body { height: 1fr; }
    #review-actions { height: 3; align-horizontal: right; }
    #review-actions Button { margin-left: 1; }
    """

    def __init__(self, plan):
        super().__init__()
        self.plan = plan

    def compose(self) -> ComposeResult:
        with Vertical(id="review"):
            yield Static(
                ("UNDO" if self.plan.get("action") == "undo" else "REVIEW")
                + "  /  "
                + str(len(self.plan["steps"]))
                + " SELECTED CHANGES",
                id="review-title",
            )
            with VerticalScroll(id="review-body"):
                for step in self.plan["steps"]:
                    o = BY_ID[step["id"]]
                    yield Static(Text(o.title, style="bold #7aa2f7"))
                    yield Static(o.explanation, markup=False)
                    if step["config"]:
                        yield Static(
                            Text(
                                json.dumps(
                                    step["config"], ensure_ascii=False, indent=2
                                ),
                                style="#a9b1d6",
                            )
                        )
                    yield Static(
                        Text(
                            (
                                "Administrator · "
                                if step["administrator"]
                                else "User configuration · "
                            )
                            + step["effect"],
                            style="#e0af68" if step["administrator"] else "#9ece6a",
                        )
                    )
                    yield Static("")
                for error in self.plan["errors"]:
                    yield Static(Text(error, style="bold #f7768e"))
            with Horizontal(id="review-actions"):
                yield Button("Back", id="back")
                yield Button(
                    "Undo changes"
                    if self.plan.get("action") == "undo"
                    else "Apply changes",
                    id="confirm",
                    variant="primary",
                    disabled=not self.plan["ok"],
                )

    @on(Button.Pressed, "#back")
    def back(self):
        self.dismiss(False)

    @on(Button.Pressed, "#confirm")
    def confirm(self):
        self.dismiss(True)

    def key_escape(self):
        self.dismiss(False)


class Wizard(App):
    TITLE = "OmarchyUtils"
    SUB_TITLE = "Desktop & unattended setup"
    CSS_PATH = "wizard.tcss"
    BINDINGS: ClassVar[list[Binding]] = [
        Binding("q", "quit", "Quit"),
        Binding("r", "refresh", "Refresh"),
        Binding("ctrl+f", "search", "Search"),
        Binding("ctrl+enter", "review", "Review"),
        Binding("escape", "clear_search", "Clear search"),
    ]

    def __init__(self, engine=None):
        super().__init__()
        self.engine = engine or Engine()
        self.selected = set()
        self.configs = {}
        self.statuses = {}
        self.visible_options = []
        self.inspected = None
        self.rebuilding = False
        self._inspect_lock = asyncio.Lock()

    def compose(self) -> ComposeResult:
        yield Header()
        with Container(id="workspace"):
            with Horizontal(id="hero"):
                with Vertical(id="intro"):
                    yield Static("OMARCHY / CONTROL ROOM", id="eyebrow")
                    yield Static("Make this machine yours.", id="headline")
                    yield Static(
                        "Inspect what is already set. Choose the rest.", id="subtitle"
                    )
                yield Static("SCANNING\nReading live configuration…", id="metrics")
            with Horizontal(id="filters"):
                yield Input(
                    placeholder="Search settings, tools, or explanations…", id="search"
                )
                yield Select(
                    [(x, x) for x in ["All", "UX Refinements", "Unattended Server"]],
                    value="All",
                    allow_blank=False,
                    id="group",
                )
            with Horizontal(id="main"):
                with Vertical(id="catalog"):
                    yield Static("OPTIONS   /   SPACE TO SELECT", id="catalog-title")
                    yield SelectionList(id="options")
                    with Horizontal(id="presets"):
                        yield Button(
                            "Select UX basics",
                            id="desktop-preset",
                            tooltip="Selects focus cycling, floating geometry, natural scrolling and Neovim. Does not apply changes.",
                        )
                        yield Button(
                            "Select server basics",
                            id="workstation-preset",
                            tooltip="Selects developer tools, persistent logs and remote utilities. Does not apply changes.",
                        )
                    yield Static(
                        "Presets select options only. Review before applying.",
                        id="preset-help",
                    )
                with VerticalScroll(id="details"):
                    yield Static("Pick an option to inspect", id="detail-title")
                    yield Static(
                        "Current state and explanations appear here.",
                        id="detail-status",
                    )
                    yield Static("", id="detail-summary")
                    yield Static("", id="detail-evidence")
                    yield Static("", id="detail-effect")
                    yield Container(id="parameters")
            with Horizontal(id="actions"):
                yield Static(
                    "No changes made until you review and confirm.", id="assurance"
                )
                yield Button("Refresh", id="refresh")
                yield Button("Undo selected", id="undo", variant="warning")
                yield Button("Review selected", id="review", variant="primary")
            yield Static("", id="result")
        yield Footer()

    def on_mount(self):
        self.theme = "tokyo-night"
        self._rebuild()
        self.refresh_status()

    def on_resize(self, event):
        self.screen.set_class(event.size.width < 105, "compact")

    def action_search(self):
        self.query_one("#search", Input).focus()

    def action_clear_search(self):
        self.query_one("#search", Input).value = ""

    def action_refresh(self):
        self.refresh_status()

    @on(Button.Pressed, "#refresh")
    def refresh_button(self):
        self.refresh_status()

    @work(exclusive=True)
    async def refresh_status(self):
        rows = await asyncio.to_thread(self.engine.statuses, self.configs)
        self.statuses = {s.id: s for s in rows}
        self._rebuild()
        if self.inspected:
            await self.inspect(self.inspected)

    def _metrics(self):
        applied = sum(s.state == "applied" for s in self.statuses.values())
        partial = sum(s.state in ["partial", "unknown"] for s in self.statuses.values())
        self.query_one("#metrics", Static).update(
            Text.assemble(
                (str(applied), "bold #9ece6a"),
                (" · APPLIED    ", "#a9b1d6"),
                (str(partial), "bold #e0af68"),
                (" · TO CHECK\n", "#a9b1d6"),
                (str(len(self.selected)), "bold #7aa2f7"),
                (" · SELECTED  /  " + str(len(OPTIONS)) + " OPTIONS", "#a9b1d6"),
            )
        )
        self.query_one("#review", Button).label = (
            "Review " + str(len(self.selected)) + " selected"
        )

    def _rebuild(self):
        self.rebuilding = True
        query = self.query_one("#search", Input).value.casefold()
        group = self.query_one("#group", Select).value
        self.visible_options = [
            o
            for o in OPTIONS
            if (group == "All" or o.section == group)
            and query
            in (o.title + " " + o.summary + " " + o.explanation + " " + o.id).casefold()
        ]
        self.visible_options.sort(key=lambda o: o.section == "Unattended Server")
        widget = self.query_one("#options", SelectionList)
        widget.clear_options()
        section = None
        positions = {}
        for o in self.visible_options:
            if o.section != section:
                section = o.section
                widget.add_option(
                    Selection(
                        Text("━━ " + section.upper() + " ━━", style="bold #7aa2f7"),
                        "section:" + section,
                        disabled=True,
                    )
                )
            positions[o.id] = widget.option_count
            status = self.statuses.get(o.id)
            state = status.state if status else "unknown"
            label = Text.assemble(
                (SYMBOLS[state] + " ", COLORS[state]),
                (o.title, "bold #c0caf5"),
                (" · " + state.upper(), COLORS[state]),
            )
            widget.add_option((label, o.id, o.id in self.selected))
        if self.visible_options:
            ids = [o.id for o in self.visible_options]
            widget.highlighted = (
                positions[self.inspected]
                if self.inspected in ids
                else positions[ids[0]]
            )
        self.rebuilding = False
        self._metrics()
        if not self.inspected and self.visible_options:
            self.call_later(self.inspect, self.visible_options[0].id)

    @on(Input.Changed, "#search")
    def search_changed(self):
        self._rebuild()

    @on(Select.Changed, "#group")
    def group_changed(self):
        self._rebuild()

    @on(SelectionList.SelectedChanged, "#options")
    def selection_changed(self):
        if self.rebuilding:
            return
        self.selected.difference_update(o.id for o in self.visible_options)
        self.selected.update(self.query_one("#options", SelectionList).selected)
        self._metrics()

    @on(SelectionList.SelectionHighlighted, "#options")
    async def highlighted(self, event):
        value = event.selection.value
        if value in BY_ID:
            await self.inspect(value)

    async def inspect(self, feature):
        async with self._inspect_lock:
            await self._inspect(feature)

    async def _inspect(self, feature):
        previous = self.inspected
        self.inspected = feature
        o = BY_ID[feature]
        status = self.statuses.get(feature)
        self.query_one("#detail-title", Static).update(
            Text(o.title, style="bold #c0caf5")
        )
        self.query_one("#detail-status", Static).update(
            Text(
                (SYMBOLS[status.state] + " " + status.state.upper())
                if status
                else "? SCANNING",
                style=COLORS[status.state] if status else "#737aa2",
            )
        )
        self.query_one("#detail-summary", Static).update(o.explanation)
        evidence = (
            "\n".join("• " + f for f in status.evidence)
            if status
            else "Reading actual configuration…"
        )
        self.query_one("#detail-evidence", Static).update(
            Text(evidence, style="#a9b1d6")
        )
        self.query_one("#detail-effect", Static).update(
            Text(
                ("ADMINISTRATOR\n" if o.system else "WHAT WILL CHANGE\n") + o.effect,
                style="#e0af68" if o.system else "#9ece6a",
            )
        )
        if previous == feature:
            return
        self.query_one("#details").scroll_home(animate=False)
        form = self.query_one("#parameters")
        await form.remove_children()
        values = self.configs.setdefault(
            feature, {p.name: p.default for p in o.parameters}
        )
        for parameter in o.parameters:
            await form.mount(
                Label(
                    parameter.label + (" *" if parameter.required else ""),
                    classes="param-label",
                )
            )
            if parameter.choices:
                control = Select(
                    [(x, x) for x in parameter.choices],
                    value=values[parameter.name],
                    allow_blank=False,
                    id="param-" + parameter.name,
                )
            else:
                control = Input(
                    value=str(values[parameter.name]),
                    placeholder=parameter.help,
                    id="param-" + parameter.name,
                )
            await form.mount(control)
            if parameter.help:
                await form.mount(
                    Static(parameter.help, classes="param-help", markup=False)
                )

    @on(Input.Changed)
    def parameter_input(self, event):
        if event.input.id and event.input.id.startswith("param-") and self.inspected:
            self.configs[self.inspected][event.input.id[6:]] = event.value

    @on(Select.Changed)
    def parameter_select(self, event):
        if (
            event.select.id
            and event.select.id.startswith("param-")
            and self.inspected
            and event.value is not Select.BLANK
        ):
            self.configs[self.inspected][event.select.id[6:]] = event.value

    @on(Button.Pressed, "#desktop-preset")
    def desktop_preset(self):
        self.selected.update(PRESETS["desktop"])
        self._rebuild()
        self.notify(
            "Selected focus cycling, geometry, natural scrolling and Neovim. No changes applied."
        )

    @on(Button.Pressed, "#workstation-preset")
    def workstation_preset(self):
        self.selected.update(PRESETS["server"])
        self._rebuild()
        self.notify(
            "Selected developer tools, persistent logs and remote utilities. No changes applied."
        )

    @on(Button.Pressed, "#review")
    def review_button(self):
        self.action_review()

    @on(Button.Pressed, "#undo")
    def undo_button(self):
        self.action_review(undo=True)

    def action_review(self, undo=False):
        if not self.selected:
            self.notify("Select an option with Space first.")
            return
        features = [o.id for o in OPTIONS if o.id in self.selected]
        plan = self.engine.plan(
            features, self.configs, interactive=True, **({"undo": True} if undo else {})
        )
        self.push_screen(
            Review(plan),
            lambda confirmed: (
                (
                    self.apply_selected(features, undo=True)
                    if undo
                    else self.apply_selected(features)
                )
                if confirmed
                else None
            ),
        )

    def apply_selected(self, features, undo=False):
        try:
            # Give sudo/cryptsetup the real terminal; restore the dashboard after
            # the selected backends finish. No password is collected by the app.
            with self.suspend():
                action = self.engine.undo if undo else self.engine.apply
                result = action(features, self.configs, yes=True, interactive=True)
            ok = result["ok"]
            self.query_one("#result", Static).update(
                Text(
                    "✓ Changes completed. Refreshing live state."
                    if ok
                    else "Some changes failed: " + "; ".join(result["errors"]),
                    style="#9ece6a" if ok else "#f7768e",
                )
            )
            if ok:
                self.selected.difference_update(features)
            self.refresh_status()
        except Exception as e:  # noqa: BLE001 — show backend failures inside the dashboard
            self.notify(str(e), severity="error", timeout=10)
