"""Deterministic link decisions, independent of Telegram and external probes."""
from dataclasses import dataclass, field


ROLES = ("link_a", "link_b")


@dataclass
class LinkHealth:
    active: str = "link_a"
    failures: dict = field(default_factory=lambda: dict.fromkeys(ROLES, 0))
    successes: dict = field(default_factory=lambda: dict.fromkeys(ROLES, 0))
    down: dict = field(default_factory=lambda: dict.fromkeys(ROLES, False))
    last_switch: float | None = None
    unavailable: bool = False

    def observe(self, results, now, *, failure_threshold=3, recovery_threshold=2, cooldown=60):
        if self.active not in ROLES or set(results) != set(ROLES):
            raise ValueError("both declared paths are required")
        if any(value is not True and value is not False and value is not None for value in results.values()):
            raise ValueError("path results must be boolean or unknown")
        if failure_threshold < 1 or recovery_threshold < 1 or cooldown < 0:
            raise ValueError("invalid monitoring thresholds")
        events = []
        for role, result in results.items():
            if result is True:
                self.failures[role] = 0
                self.successes[role] = min(recovery_threshold, self.successes[role] + 1)
                if self.down[role] and self.successes[role] >= recovery_threshold:
                    self.down[role] = False
                    events.append({"kind": "link_recovered", "role": role})
            else:
                self.successes[role] = 0
                self.failures[role] = min(failure_threshold, self.failures[role] + 1)
                if not self.down[role] and self.failures[role] >= failure_threshold:
                    self.down[role] = True
                    events.append({"kind": "link_unavailable", "role": role})
        reserve = next(role for role in ROLES if role != self.active)
        cooled = self.last_switch is None or now - self.last_switch >= cooldown
        if (self.failures[self.active] >= failure_threshold and results[reserve] is True
                and self.successes[reserve] >= recovery_threshold and cooled):
            previous = self.active
            self.active, self.last_switch = reserve, now
            events.append({"kind": "link_switched", "previous": previous, "active": reserve})
        unavailable = all(self.down[role] for role in ROLES)
        if unavailable != self.unavailable:
            self.unavailable = unavailable
            events.append({"kind": "all_links_unavailable" if unavailable else "link_path_recovered", "active": self.active})
        return events
