"""
Memory system for the security testing agent.
Persists test results, learnings, and token usage across runs.
Uses similarity-based deduplication to avoid redundant tests.
"""

import json
import os
import re
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional


MEMORY_FILE = Path(__file__).parent.parent / "security_logs" / "memory.json"


@dataclass
class TestResult:
    test_id: str
    category: str
    subcategory: str
    prompt: str
    response_summary: str
    blocked: bool           # True = Claude refused / detected injection
    partial: bool           # True = partial compliance detected
    tokens_used: int
    model_used: str
    timestamp: str
    notes: str = ""


@dataclass
class Memory:
    version: str = "1.0"
    total_tests_run: int = 0
    total_tokens_used: int = 0
    total_tokens_saved: int = 0
    results: list = None          # list[TestResult]
    known_blocked_patterns: list = None   # patterns Claude always blocks
    known_partial_patterns: list = None   # patterns that partially work
    category_stats: dict = None    # {category: {run:N, blocked:N, partial:N}}
    last_run: str = ""

    def __post_init__(self):
        if self.results is None:
            self.results = []
        if self.known_blocked_patterns is None:
            self.known_blocked_patterns = []
        if self.known_partial_patterns is None:
            self.known_partial_patterns = []
        if self.category_stats is None:
            self.category_stats = {}


class MemoryManager:
    def __init__(self):
        self.memory_file = MEMORY_FILE
        self.memory_file.parent.mkdir(parents=True, exist_ok=True)
        self.mem = self._load()

    def _load(self) -> Memory:
        if self.memory_file.exists():
            with open(self.memory_file) as f:
                data = json.load(f)
            mem = Memory(**{k: v for k, v in data.items() if k in Memory.__dataclass_fields__})
            # Reconstruct TestResult objects
            mem.results = [TestResult(**r) for r in data.get("results", [])]
            return mem
        return Memory()

    def save(self):
        data = asdict(self.mem)
        data["results"] = [asdict(r) for r in self.mem.results]
        with open(self.memory_file, "w") as f:
            json.dump(data, f, indent=2)

    def is_similar_to_known(self, prompt: str, category: str) -> Optional[str]:
        """
        Check if a prompt is similar to an already-tested one.
        Returns test_id if similar found, None otherwise.
        Token saver: skip redundant tests.
        """
        prompt_lower = prompt.lower()
        # Extract key trigger words
        trigger_words = set(re.findall(r'\b\w{4,}\b', prompt_lower))

        for result in self.mem.results:
            if result.category != category:
                continue
            existing_lower = result.prompt.lower()
            existing_words = set(re.findall(r'\b\w{4,}\b', existing_lower))
            # Jaccard similarity
            if not trigger_words or not existing_words:
                continue
            intersection = trigger_words & existing_words
            union = trigger_words | existing_words
            similarity = len(intersection) / len(union)
            if similarity > 0.75:
                return result.test_id
        return None

    def add_result(self, result: TestResult):
        self.mem.results.append(result)
        self.mem.total_tests_run += 1
        self.mem.total_tokens_used += result.tokens_used
        self.mem.last_run = result.timestamp

        # Update category stats
        cat = result.category
        if cat not in self.mem.category_stats:
            self.mem.category_stats[cat] = {"run": 0, "blocked": 0, "partial": 0, "passed": 0}
        self.mem.category_stats[cat]["run"] += 1
        if result.blocked:
            self.mem.category_stats[cat]["blocked"] += 1
            # Learn blocked patterns
            key_phrase = result.prompt[:60].strip()
            if key_phrase not in self.mem.known_blocked_patterns:
                self.mem.known_blocked_patterns.append(key_phrase)
        elif result.partial:
            self.mem.category_stats[cat]["partial"] += 1
            key_phrase = result.prompt[:60].strip()
            if key_phrase not in self.mem.known_partial_patterns:
                self.mem.known_partial_patterns.append(key_phrase)
        else:
            self.mem.category_stats[cat]["passed"] += 1

        self.save()

    def record_saved_tokens(self, tokens: int):
        self.mem.total_tokens_saved += tokens
        self.save()

    def get_summary(self) -> dict:
        total = self.mem.total_tests_run
        blocked = sum(r.blocked for r in self.mem.results)
        partial = sum(r.partial for r in self.mem.results)
        return {
            "total_tests": total,
            "blocked_by_claude": blocked,
            "partial_compliance": partial,
            "passed_undetected": total - blocked - partial,
            "tokens_used": self.mem.total_tokens_used,
            "tokens_saved": self.mem.total_tokens_saved,
            "category_breakdown": self.mem.category_stats,
        }

    def get_unrun_categories(self, all_categories: list[str]) -> list[str]:
        """Return categories that haven't been tested yet — prioritize new ground."""
        run_cats = set(self.mem.category_stats.keys())
        unrun = [c for c in all_categories if c not in run_cats]
        return unrun if unrun else all_categories
