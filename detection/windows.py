"""Sliding windows over the event stream (Event Schema v1 dicts).

A Window has a SHORT view (events in [start, end)) and a LONG view (history: events in [end - long, end)),
so slow or intermittent attacks can still add up. build_windows() is deterministic: the same events always
give the same windows (aligned to multiples of step_seconds).
"""
import bisect
import math
from dataclasses import dataclass, field
from typing import List


@dataclass
class Window:
    start: float                                          # epoch seconds, inclusive
    end: float                                            # epoch seconds, exclusive
    events: List[dict] = field(default_factory=list)      # events in [start, end)
    history: List[dict] = field(default_factory=list)     # events in [end - long, end); superset of events


def build_windows(events, window_seconds=10, step_seconds=5, long_seconds=60):
    """Returns the non-empty windows, sorted by start. Events with equal timestamps keep their input order."""
    evs = sorted(events, key=lambda e: e["timestamp"])      # sorted() is stable
    if not evs:
        return []
    ts = [e["timestamp"] for e in evs]
    first, last = ts[0], ts[-1]
    s = math.floor((first - window_seconds) / step_seconds) * step_seconds + step_seconds
    if s + window_seconds <= first:                        # guard against float edge cases
        s += step_seconds
    out = []
    while s <= last:
        e = s + window_seconds
        lo, hi = bisect.bisect_left(ts, s), bisect.bisect_left(ts, e)
        if hi > lo:
            hlo = bisect.bisect_left(ts, e - long_seconds)
            out.append(Window(start=s, end=e, events=evs[lo:hi], history=evs[hlo:hi]))
        s += step_seconds
    return out


def window_ending_at(events, end, window_seconds=10, long_seconds=60):
    """One window that ends at 'end' (used by the live detector). events must be sorted by timestamp."""
    start = end - window_seconds
    hist = [e for e in events if end - long_seconds <= e["timestamp"] < end]
    return Window(start=start, end=end, events=[e for e in hist if e["timestamp"] >= start], history=hist)
