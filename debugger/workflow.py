"""Profile-driven breakpoint and stage classification."""

from __future__ import annotations

from copy import deepcopy
import importlib


class GenericStageTracker:
    """Classify stops using declarative function, caller, and occurrence rules."""

    def __init__(self, stages: list[dict]) -> None:
        """Copy configured stages and initialize hit counts."""
        self.stages = deepcopy(stages)
        self._hits: dict[str, int] = {}

    def reset(self) -> None:
        """Forget function occurrence counts for a new run."""
        self._hits.clear()

    def classify(
        self,
        function: str | None,
        frames: list[dict[str, str]] | None = None,
    ) -> dict | None:
        """Return the first configured stage whose declarative rules match."""
        if not function:
            return None
        hit = self._hits.get(function, 0) + 1
        self._hits[function] = hit
        callers = {frame.get("func") for frame in frames or []}
        for stage in sorted(self.stages, key=lambda item: item.get("order", 0)):
            if function not in stage.get("functions", []):
                continue
            occurrence = stage.get("occurrence")
            if occurrence is not None and hit != int(occurrence):
                continue
            required_callers = set(stage.get("required_callers", []))
            if required_callers and not required_callers.issubset(callers):
                continue
            result = deepcopy(stage)
            result["function_hit"] = hit
            return result
        return None


class Workflow:
    """Expose one profile's tracker, public stages, and breakpoints."""

    def __init__(self, profile: dict) -> None:
        """Load an optional workflow module or declarative stage list."""
        module_name = profile.get("workflow_module")
        if module_name:
            module = importlib.import_module(str(module_name))
            self.tracker = module.StageTracker()
            self.stages = module.public_stages()
            module_breakpoints = module.breakpoint_functions()
        else:
            self.stages = deepcopy(profile.get("stages") or [])
            self.tracker = GenericStageTracker(self.stages)
            module_breakpoints = []
        self.breakpoints = list(
            dict.fromkeys(module_breakpoints + list(profile.get("breakpoints") or []))
        )

    def public_stages(self) -> list[dict]:
        """Return browser-safe stages in display order."""
        return deepcopy(sorted(self.stages, key=lambda item: item.get("order", 0)))
