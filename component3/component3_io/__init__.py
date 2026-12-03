"""CIRCUIT Component 3, Phase 2: input, simulation, replay and event logs.

This package uses the approved Phase 1 safe core without changing it. It reads
messages and reports information. It cannot send, forward, block or change CAN
messages, and it does not talk to CAN hardware.
"""
from .event_log import (EventLog, EventLogError, LogCorruptError, LogFullError, read_run)
from .formats import MalformedInput, encode_message, parse_line
from .paths import PathRefused
from .pipeline import Pipeline, RunSummary
from .replay import (APPROVED_DEVELOPMENT_LOGS, PacedSource, ReplayRefused,
                     open_development_replay)
from .simulator import SCENARIOS, simulate
from .sources import (ENDED, WAITING, FileSource, IterableSource, PipeSource, QueueSource,
                      Source, SourceClosed)

__all__ = ["APPROVED_DEVELOPMENT_LOGS", "ENDED", "EventLog", "EventLogError", "FileSource",
           "IterableSource", "LogCorruptError", "LogFullError", "MalformedInput",
           "PacedSource", "PathRefused", "PipeSource", "Pipeline", "QueueSource",
           "ReplayRefused", "RunSummary", "SCENARIOS", "Source", "SourceClosed", "WAITING",
           "encode_message", "open_development_replay", "parse_line", "read_run", "simulate"]
