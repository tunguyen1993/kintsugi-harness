"""Opt-in pytest feedback. Learn only from complete runs of the same tests."""
from __future__ import annotations

import hashlib

import pytest

_WINDOW = 5
_MAX_TESTS = 50000


def _key(nodeid):
    return hashlib.sha256(nodeid.encode("utf-8", "surrogatepass")).hexdigest()


def _read(cache, key, known):
    state = cache.get(key, None)
    if not isinstance(state, dict) or type(state.get("shadow")) is not bool:
        return [], False
    history = state.get("history")
    if not isinstance(history, list) or len(history) > _WINDOW:
        return [], False
    for row in history:
        if not isinstance(row, list) or len(row) > len(known):
            return [], False
        if not all(isinstance(k, str) and k in known for k in row):
            return [], False
    return history, state["shadow"]


def _candidate(order, history):
    # One vote per failing run. The most recent run breaks ties.
    scores = {}
    for age, failures in enumerate(reversed(history)):
        for k in set(failures):
            count, last = scores.get(k, (0, age))
            scores[k] = count + 1, last
    return sorted(order, key=lambda k: (-scores.get(k, (0, 0))[0], scores.get(k, (0, 0))[1]))


def _rank(order, failures):
    return next((i for i, key in enumerate(order, 1) if key in failures), None)


def pytest_configure(config):
    if not hasattr(config, "cache") or hasattr(config, "workerinput"):
        return
    if any(config.getoption(name, default=False)
           for name in ("collectonly", "lf", "failedfirst", "newfirst", "numprocesses")):
        return
    config.pluginmanager.register(_Feedback(config.cache), "kintsugi-feedback-recorder")


class _Feedback:
    def __init__(self, cache):
        self.cache = cache
        self.active = False
        self.completed = set()
        self.failures = set()
        self.summary = ""

    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, items):
        if not 1 < len(items) <= _MAX_TESTS:
            return
        self.original = [_key(item.nodeid) for item in items]
        self.known = set(self.original)
        if len(self.known) != len(items):
            return
        self.key = "kintsugi/feedback-v1/" + _key("".join(sorted(self.known)))
        self.history, self.shadow = _read(self.cache, self.key, self.known)
        self.candidate = _candidate(self.original, self.history)
        self.expected = self.original if self.shadow else self.candidate
        by_id = dict(zip(self.original, items))
        items[:] = [by_id[k] for k in self.expected]
        self.active = True

    def pytest_runtest_logreport(self, report):
        if not self.active:
            return
        key = _key(report.nodeid)
        if key not in self.known or report.outcome == "rerun":
            self.active = False
            return
        if report.failed:
            self.failures.add(key)
        if report.when == "teardown":
            if key in self.completed:
                self.active = False
            self.completed.add(key)

    def pytest_sessionfinish(self, session, exitstatus):
        if not self.active or exitstatus not in (0, 1) or self.completed != self.known:
            return
        if [_key(i.nodeid) for i in session.items] != self.expected:
            return
        original = _rank(self.original, self.failures)
        candidate = _rank(self.candidate, self.failures)
        shadow = self.shadow
        if original is not None and candidate != original:
            shadow = candidate > original
        history = (self.history + [sorted(self.failures)])[-_WINDOW:]
        if not any(history):
            shadow = False
        self.cache.set(self.key, {"history": history, "shadow": shadow})
        mode = "shadow" if self.shadow else "active"
        next_mode = "shadow" if shadow else "active"
        self.summary = (
            f"Kintsugi feedback: mode={mode} completed={len(self.completed)} "
            f"original_rank={original or '-'} candidate_rank={candidate or '-'} next={next_mode}"
        )

    def pytest_terminal_summary(self, terminalreporter):
        if self.summary:
            terminalreporter.write_line(self.summary)
