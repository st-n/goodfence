"""Strict snapshot inputs and exact directed dependency evaluation."""

from __future__ import annotations

import io
import json
import posixpath
import stat
import tokenize
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import date
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path

from goodfence import git_io
from goodfence.agent.safeio import (
    LayerInputReadError as LayerInputReadError,
    UnsafePathError,
    layer_worktree_stat,
    list_nongit_layer_paths,
    read_layer_worktree_bytes,
    track_layer_listing,
    verify_worktree_reads,
)
from goodfence.baseline import BASELINE_REL, WAIVERS_REL
from goodfence.config import GoodfenceConfig, matches_any_glob
from goodfence.layer_config import (
    LAYER_ALL_RULE_IDS as LAYER_ALL_RULE_IDS,
    LAYER_RULE_FORBIDDEN as LAYER_RULE_FORBIDDEN,
    LAYER_RULE_INTEGRITY as LAYER_RULE_INTEGRITY,
    LAYER_RULE_STALE as LAYER_RULE_STALE,
    LAYER_RULE_UNRESOLVED as LAYER_RULE_UNRESOLVED,
    LAYER_SUPPORTED_LANGS,
    MAX_OPERAND_BYTES,
    compact_json,
    is_external_name,
    is_layer_path,
    layer_finding_rule,
    parse_layer_waivers,
)
from goodfence.model import (
    Finding, LayerCandidate, LayerEdgeRecord, LayerInputError, LayerKey, LayerMeasurement,
    LayerRef, LayerRule, LayerRuleReport, LayerSink, LayerSite,
)

MAX_MANIFEST_BYTES = 1024**2
_MAX_CANDIDATES = 256
_MAX_EDGE_SITES = 1_000_000
_BLOB_BATCH_ENTRIES = 256
_BLOB_BATCH_BYTES = 8 * 1024**2
_FRONTEND_CAPS = frozenset({
    "layer-candidate-cap", "layer-operand-cap", "layer-redirect-cap",
    "layer-input-entry-cap", "layer-input-byte-cap", "manifest-byte-cap",
    "manifest-byte-limit", "manifest-depth-cap", "tsconfig-extends-cap", "python-parse-cap",
})
_SOURCE_ERRORS = frozenset({"python-syntax", "python-decode", "invalid-operand", "jsts-loader-syntax"})
_METADATA_LANG = {
    "Cargo.toml": "rust", "package.json": "jsts", "tsconfig.json": "jsts",
    "jsconfig.json": "jsts", "pnpm-workspace.yaml": "jsts",
}


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _decode_layer_text(raw: bytes, path: str = "", *, python: bool = False) -> str:
    if b"\0" in raw:
        raise LayerInputReadError(path, "nul-byte")
    cause = "python-decode" if python else "invalid-utf8"
    try:
        encoding = "utf-8-sig"
        if python:
            physical = raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
            encoding, _ = tokenize.detect_encoding(io.BytesIO(physical).readline)
        text = raw.decode(encoding, errors="strict")
    except (UnicodeError, SyntaxError, LookupError) as exc:
        raise LayerInputReadError(path, cause) from exc
    if "\0" in text:
        raise LayerInputReadError(path, "nul-byte")
    return _normalize_newlines(text)


def normalize_layer_text(raw: bytes) -> tuple[str, list[int]]:
    """Return UTF-8 text and zero-based line starts. The first start is physical line 1."""
    text = _decode_layer_text(raw)
    return text, [0, *(offset + 1 for offset, char in enumerate(text) if char == "\n")]


def _outside_source_universe(path: str) -> bool:
    return ".git" in path.split("/") or path.split("/", 1)[0] == ".goodfence"


def _source_in_rule(rule: LayerRule, lang: str, path: str) -> bool:
    return lang in rule.langs and matches_any_glob(path, rule.from_globs) and not matches_any_glob(path, rule.except_from)


def _could_match_below(path: str, selectors: Sequence[str]) -> bool:
    """Check whether a blocked path could hide a descendant matching a selector."""
    components = path.split("/")
    for selector in selectors:
        pattern = selector.split("/")
        matched = [True] + [False] * len(components)
        for index, part in enumerate(pattern):
            if part == "**":
                for pos in range(1, len(matched)):
                    matched[pos] = matched[pos] or matched[pos - 1]
            else:
                matched = [False] + [
                    prior and fnmatchcase(component, part)
                    for prior, component in zip(matched, components)
                ]
            if matched[-1] and (index < len(pattern) - 1 or part == "**"):
                return True
    return False


@dataclass(frozen=True, slots=True)
class _SnapshotEntry:
    issue: str = ""
    oid: str = ""
    identity: tuple[int, int, int] | None = None


class LayerSnapshot:
    """One bounded raw input snapshot, with lazy metadata reads and batched tree source reads."""

    def __init__(self, repo: Path, config: GoodfenceConfig, *, tree_oid: str | None = None) -> None:
        self.repo = repo.resolve()
        self.tree_oid = tree_oid
        self.excluded_dirs = frozenset(config.exclude_dirs) | {".git"}
        self.skip_globs = config.generated_globs + config.vendor_globs
        self._entries = self._list_entries()
        self.all_repo_paths = frozenset(path for path, entry in self._entries.items() if not entry.issue)
        self.eligible_paths = frozenset(path for path in self.all_repo_paths if not self.excluded(path))
        self.file_reads: dict[str, int] = {}
        self.fatal_error: LayerInputReadError | None = None
        self._remaining = git_io._MAX_SOURCE
        self._seen: git_io._ReadMap = {}

    def excluded(self, path: str) -> bool:
        return git_io._path_is_excluded(path, self.excluded_dirs, self.skip_globs)

    def _list_entries(self) -> dict[str, _SnapshotEntry]:
        if self.tree_oid is not None:
            tree, err = git_io.list_tree_entries_raw(self.repo, self.tree_oid)
            if err:
                raise LayerInputReadError(".", "tree-listing", err, fatal=True)
            paths = dict.fromkeys(tree, "")
        else:
            tree = {}
            paths, err = git_io.list_worktree_paths_raw(self.repo)
            if err:
                raise LayerInputReadError(".", "worktree-listing", err, fatal=True)
            if paths is None:
                try:
                    paths = list_nongit_layer_paths(self.repo, git_io._MAX_ENTRIES)
                except LayerInputReadError:
                    raise
                except (OSError, RecursionError) as exc:
                    raise LayerInputReadError(".", "worktree-listing", str(exc), fatal=True) from exc
        entries: dict[str, _SnapshotEntry] = {}
        for raw, marker in sorted(paths.items()):
            path = raw.decode("utf-8", errors="surrogateescape")
            if _outside_source_universe(path):
                continue
            if not is_layer_path(path):
                cause = "path-encoding" if any(0xDC80 <= ord(char) <= 0xDCFF for char in path) else "path-spelling"
                entries[path] = _SnapshotEntry(cause)
                continue
            if self.tree_oid is not None:
                mode, kind, oid = tree[raw]
                issue = {"120000": "symlink", "160000": "gitlink"}.get(mode, "unsafe-path")
                entries[path] = (
                    _SnapshotEntry(oid=oid) if kind == "blob" and mode in {"100644", "100755"}
                    else _SnapshotEntry(issue)
                )
                continue
            try:
                st = layer_worktree_stat(self.repo, path)
            except UnsafePathError:
                entries[path] = _SnapshotEntry("unsafe-ancestor")
                continue
            except OSError as exc:
                raise LayerInputReadError(path, "worktree-listing", str(exc), fatal=True) from exc
            if st is None:
                continue  # A tracked deletion is absent from the worktree snapshot.
            issue = ("symlink" if stat.S_ISLNK(st.st_mode) else "gitlink" if marker == "gitlink"
                     else "" if stat.S_ISREG(st.st_mode) else "unsafe-path")
            entries[path] = _SnapshotEntry(issue, identity=(st.st_dev, st.st_ino, st.st_mode))
        return entries

    def _verify_listing(self) -> None:
        try:
            if self._entries != self._list_entries():
                raise ValueError("layer worktree listing changed during measurement")
        except LayerInputReadError as exc:
            raise ValueError(str(exc)) from exc

    def verify(self) -> None:
        """Recheck names, modes and consumed worktree inputs before using the measurement."""
        if self.fatal_error is not None:
            raise self.fatal_error
        if self.tree_oid is None:
            self._verify_listing()
            verify_worktree_reads(self._seen)
            track_layer_listing(self._verify_listing)

    def record_listing_errors(
        self, sink: LayerSink, rules: Sequence[LayerRule], path_language: Callable[[str], str],
    ) -> None:
        for path, entry in self._entries.items():
            if not entry.issue:
                continue
            lang = path_language(path)
            directory, filename = posixpath.split(path)
            for rule in rules:
                for rule_lang in rule.langs:
                    selectors = rule.from_globs + rule.to_globs
                    relevant_metadata = _METADATA_LANG.get(filename) == rule_lang and (
                        not directory or _could_match_below(directory, selectors)
                    )
                    # Lossy spellings cannot be used as evidence that a path is out of scope.
                    if (entry.issue in {"path-encoding", "path-spelling", "unsafe-ancestor"}
                            or (lang == rule_lang and _source_in_rule(rule, lang, path))
                            or matches_any_glob(path, rule.to_globs)
                            or _could_match_below(path, selectors) or relevant_metadata):
                        sink.record_error(LayerInputError(rule.id, rule_lang, path, entry.issue))

    def _entry(self, path: str) -> _SnapshotEntry:
        if not is_layer_path(path) or _outside_source_universe(path):
            raise LayerInputReadError(path, "unsafe-path")
        entry = self._entries.get(path)
        if entry is None:
            ancestors = path.split("/")[:-1]
            while ancestors:
                parent = self._entries.get("/".join(ancestors))
                if parent is not None and parent.issue:
                    raise LayerInputReadError(path, parent.issue)
                ancestors.pop()
            raise LayerInputReadError(path, "missing-input")
        if entry.issue:
            raise LayerInputReadError(path, entry.issue)
        return entry

    def _limit(self, path: str, file_limit: int | None) -> tuple[int, str]:
        budget = self.file_reads.get(path, self._remaining)
        if file_limit is not None and file_limit <= budget:
            return file_limit, "manifest-byte-limit"
        return budget, "source-byte-limit"

    def _charge(self, path: str, size: int, file_limit: int | None = None) -> None:
        if path in self.file_reads and self.file_reads[path] != size:
            raise LayerInputReadError(path, "changed-during-read", fatal=True)
        limit, cause = self._limit(path, file_limit)
        if size > limit:
            raise LayerInputReadError(path, cause, f"maximum {limit} bytes", fatal=True)
        if path not in self.file_reads:
            self.file_reads[path] = size
            self._remaining -= size

    def _read_worktree(self, path: str, entry: _SnapshotEntry, file_limit: int | None) -> bytes:
        assert entry.identity is not None
        limit, cause = self._limit(path, file_limit)
        raw = read_layer_worktree_bytes(self.repo, path, limit, listed=entry.identity, seen=self._seen, limit_cause=cause)
        self._charge(path, len(raw), file_limit)
        return raw

    def _blob_sizes(self, oids: list[str]) -> dict[str, int]:
        info, err = git_io.cat_file_batch_check(self.repo, oids)
        if err or any(kind != "blob" for kind, _ in info.values()):
            raise LayerInputReadError(".", "tree-blob-metadata", err or "expected Git blobs", fatal=True)
        return {oid: size for oid, (_, size) in info.items()}

    def _blobs(self, oids: list[str]) -> dict[str, bytes]:
        blobs, err = git_io.read_blobs_batch(self.repo, oids)
        if err:
            raise LayerInputReadError(".", "tree-blob-read", err, fatal=True)
        return blobs

    def read_bytes(self, rel_path: str) -> bytes:
        """Read required metadata under the manifest and snapshot budgets, returning original bytes."""
        try:
            entry = self._entry(rel_path)
            if self.tree_oid is None:
                raw = self._read_worktree(rel_path, entry, MAX_MANIFEST_BYTES)
            else:
                size = self._blob_sizes([entry.oid])[entry.oid]
                self._charge(rel_path, size, MAX_MANIFEST_BYTES)
                raw = self._blobs([entry.oid])[entry.oid]
            _decode_layer_text(raw, rel_path, python=rel_path.lower().endswith(".py"))
            return raw
        except LayerInputReadError as exc:
            if exc.fatal:
                self.fatal_error = exc
            raise

    def source_bytes(self, paths: Iterable[str]) -> Iterator[tuple[str, bytes]]:
        """Read selected importers. Even identical blobs are charged once per consumed path."""
        if self.fatal_error is not None:
            raise self.fatal_error
        try:
            yield from self._source_bytes(paths)
        except LayerInputReadError as exc:
            if exc.fatal:
                self.fatal_error = exc
            raise

    def _source_bytes(self, paths: Iterable[str]) -> Iterator[tuple[str, bytes]]:
        wanted = [(path, self._entry(path)) for path in sorted(set(paths))]
        if self.tree_oid is None:
            for path, entry in wanted:
                yield path, self._read_worktree(path, entry, _source_limit(path))
            return

        sizes = self._blob_sizes([entry.oid for _, entry in wanted])
        for path, entry in wanted:
            self._charge(path, sizes[entry.oid], _source_limit(path))
        batch: list[tuple[str, str]] = []
        batch_bytes = 0
        for path, entry in wanted:
            size = sizes[entry.oid]
            if batch and (len(batch) == _BLOB_BATCH_ENTRIES or batch_bytes + size > _BLOB_BATCH_BYTES):
                yield from self._source_batch(batch)
                batch, batch_bytes = [], 0
            batch.append((path, entry.oid))
            batch_bytes += size
        if batch:
            yield from self._source_batch(batch)

    def _source_batch(self, batch: list[tuple[str, str]]) -> Iterator[tuple[str, bytes]]:
        blobs = self._blobs([oid for _, oid in batch])
        for path, oid in batch:
            yield path, blobs[oid]


def _source_limit(path: str) -> int | None:
    return MAX_MANIFEST_BYTES if posixpath.basename(path) == "Cargo.toml" else None


def decode_layer_source(raw: bytes, lang: str, path: str) -> str:
    return _decode_layer_text(raw, path, python=lang == "python")


@dataclass(slots=True)
class _Reference:
    ref: LayerRef
    candidates: set[LayerCandidate]


@dataclass(slots=True)
class _RuleInventory:
    sources: set[str] = field(default_factory=set)
    references: int = 0
    unresolved: int = 0
    owners: set[tuple[str, str]] = field(default_factory=set)
    excluded: set[str] = field(default_factory=set)
    edges: set[LayerKey] = field(default_factory=set)


class LayerCollector(LayerSink):
    """Merge physical facts, then evaluate each source's applicable rules independently."""

    def __init__(
        self, rules: Sequence[LayerRule], *,
        active_langs: Iterable[str] = LAYER_SUPPORTED_LANGS,
        all_repo_paths: Iterable[str] = (),
        excluded_paths: Iterable[str] = (),
        uncovered_files: Iterable[str] = (),
    ) -> None:
        langs = frozenset(active_langs)
        self.active_rules = tuple(sorted((rule for rule in rules if langs.intersection(rule.langs)), key=lambda rule: rule.id))
        self.omitted_rules = tuple(sorted(rule.id for rule in rules if not set(rule.langs) <= langs))
        self._langs = langs
        self._rules_by_lang = {
            lang: tuple(rule for rule in self.active_rules if lang in rule.langs) for lang in langs
        }
        self._paths = frozenset(all_repo_paths)
        self._excluded = frozenset(excluded_paths)
        self._uncovered = frozenset(uncovered_files)
        self._sources: dict[tuple[str, str], tuple[LayerRule, ...]] = {}
        self._owners: dict[str, set[tuple[str, str]]] = defaultdict(set)
        self._errors: set[LayerInputError] = set()
        self._references: dict[tuple[object, ...], _Reference] = {}
        self._measurement: LayerMeasurement | None = None
        self._fatal_error: LayerInputReadError | None = None

    def _cap(self, path: str, cause: str, detail: str = "") -> LayerInputReadError:
        self._fatal_error = LayerInputReadError(path, cause, detail, fatal=True)
        return self._fatal_error

    def note_source(self, lang: str, path: str) -> None:
        if (lang, path) not in self._sources and path not in self._excluded:
            self._sources[lang, path] = tuple(
                rule for rule in self._rules_by_lang.get(lang, ()) if _source_in_rule(rule, lang, path)
            )

    def note_owner(self, lang: str, owner_kind: str, owner: str) -> None:
        self._owners[lang].add(self._owner(owner_kind, owner))

    def _owner(self, kind: str, owner: str) -> tuple[str, str]:
        return ("excluded_path" if kind == "path" and owner in self._excluded else kind, owner)

    def record_error(self, err: LayerInputError) -> None:
        if err.cause == "cargo-selector-granularity":
            raise LayerInputReadError(err.input_path, err.cause, f"rule {err.rule_id}: {err.detail}", fatal=True)
        if err.cause in _FRONTEND_CAPS:
            raise self._cap(err.input_path, err.cause, err.detail)
        if err.rule_id:
            if any(rule.id == err.rule_id and (not err.lang or err.lang in self._langs and err.lang in rule.langs)
                   for rule in self.active_rules):
                self._errors.add(err)
        else:
            for rule in self._rules_by_lang.get(err.lang, self.active_rules if not err.lang else ()):
                if err.cause not in _SOURCE_ERRORS or _source_in_rule(rule, err.lang, err.input_path):
                    self._errors.add(replace(err, rule_id=rule.id))

    def record(self, ref: LayerRef) -> None:
        self.note_source(ref.lang, ref.source)
        if not self._sources.get((ref.lang, ref.source)):
            return
        if len(ref.candidates) > _MAX_CANDIDATES:
            raise self._cap(ref.source, "candidate-limit")
        try:
            size = len(ref.raw_operand.encode("utf-8"))
        except UnicodeError:
            self.record_error(LayerInputError("", ref.lang, ref.source, "invalid-operand", ref.site.line))
            return
        if size > MAX_OPERAND_BYTES:
            raise self._cap(ref.source, "operand-byte-limit")
        # Root contexts can contribute alternatives to the same physical reference. Separate
        # operands at one site (such as grouped import leaves) remain independent references.
        identity = (
            ref.lang, ref.source, ref.site.offset, ref.site.form, ref.raw_operand,
            ref.is_dev, ref.is_build, ref.target_scope,
        )
        candidates = ref.candidates or (LayerCandidate("unresolved", "", "unresolved", ""),)
        prior = self._references.get(identity)
        if prior is None:
            self._references[identity] = _Reference(ref, set(candidates))
            return
        for candidate in candidates:
            if candidate not in prior.candidates and len(prior.candidates) == _MAX_CANDIDATES:
                raise self._cap(ref.source, "candidate-limit")
            prior.candidates.add(candidate)
        if _site_order(ref.site) < _site_order(prior.ref.site):
            prior.ref = ref

    def finish(self) -> LayerMeasurement:
        if self._fatal_error is not None:
            raise self._fatal_error
        if self._measurement is not None:
            return self._measurement
        inventory = {rule.id: _RuleInventory() for rule in self.active_rules}
        listed_by_lang: dict[str, set[str]] = defaultdict(set)
        for (lang, path), rules in self._sources.items():
            listed_by_lang[lang].add(path)
            for rule in rules:
                inventory[rule.id].sources.add(path)

        sites: dict[LayerKey, dict[tuple[str, int], tuple[LayerSite, str]]] = defaultdict(dict)
        remaining = _MAX_EDGE_SITES
        encountered: dict[str, set[tuple[str, str]]] = defaultdict(set)
        while self._references:
            _, fact = self._references.popitem()
            ref, candidates = fact.ref, fact.candidates
            owners = {self._owner(c.owner_kind, c.owner) for c in candidates if c.owner}
            encountered[ref.lang].update(owners)
            for rule in self._sources[ref.lang, ref.source]:
                if ref.lang == "rust" and ref.is_dev and not rule.dev:
                    continue
                report = inventory[rule.id]
                report.references += 1
                report.owners.update(owners)
                report.excluded.update(owner for kind, owner in owners if kind == "excluded_path"
                                       and not matches_any_glob(owner, rule.to_globs))
                endpoints, ambiguous = _resolve(rule, ref, candidates)
                if ambiguous:
                    report.unresolved += 1
                    endpoints = {("unresolved", compact_json((ref.site.form, ref.raw_operand)))}
                if not endpoints:
                    continue
                evidence = _reference_evidence(ref, owners, len(candidates) > 1)
                for kind, target in endpoints:
                    key = LayerKey(rule.id, ref.lang, ref.source, kind, target)
                    site_id = (ref.site.file, ref.site.offset)
                    value = (ref.site, evidence)
                    previous = sites[key].get(site_id)
                    if previous is None:
                        if remaining == 0:
                            raise self._cap(ref.source, "edge-site-limit")
                        remaining -= 1
                    elif (_site_order(previous[0]), previous[1]) <= (_site_order(ref.site), evidence):
                        continue
                    sites[key][site_id] = value
                    report.edges.add(key)

        records: dict[LayerKey, LayerEdgeRecord] = {}
        for key, locations in sorted(sites.items()):
            ordered = sorted(locations.values(), key=lambda pair: _site_order(pair[0]))
            records[key] = LayerEdgeRecord(key, tuple(site for site, _ in ordered), ordered[0][1])
        reports: list[LayerRuleReport] = []
        for rule in self.active_rules:
            report = inventory[rule.id]
            for lang in rule.langs:
                # An owner without a reference has no source identity. Only credit it
                # when all observed sources of that language are in this rule's scope.
                if rule.dev and listed_by_lang[lang] and listed_by_lang[lang] <= report.sources:
                    report.owners.update(self._owners[lang] - encountered[lang])
            report.excluded.update(owner for kind, owner in report.owners if kind == "excluded_path"
                                   and not matches_any_glob(owner, rule.to_globs))
            source_paths = set().union(*(listed_by_lang[lang] for lang in rule.langs))
            paths = self._paths or source_paths | {owner for kind, owner in report.owners if kind in {"path", "excluded_path"}}
            unmatched = _unmatched_selectors(rule, source_paths, paths)
            reports.append(LayerRuleReport(
                rule.id, len(report.sources), report.references, report.unresolved,
                tuple(sorted(report.owners)), unmatched, tuple(sorted(report.excluded)),
                tuple(sorted(path for path in self._uncovered if matches_any_glob(path, rule.from_globs)
                             and not matches_any_glob(path, rule.except_from))),
                tuple(records[key] for key in sorted(report.edges)),
            ))

        errors = tuple(sorted(self._errors, key=lambda err: (
            err.rule_id, err.lang, err.input_path, err.cause, err.line or 0, err.detail,
        )))
        status = "invalid" if errors else "partial" if self.omitted_rules else "complete"
        self._measurement = LayerMeasurement(
            status, self.omitted_rules, frozenset(records), records, errors, tuple(reports), self.active_rules,
        )
        return self._measurement


def _site_order(site: LayerSite) -> tuple[str, int, str, int, str]:
    return (*site.site_key, site.line, site.provenance)


def _unmatched_selectors(rule: LayerRule, sources: set[str], paths: Iterable[str]) -> tuple[str, ...]:
    unmatched = set()
    for selectors, listing in ((rule.from_globs + rule.except_from, sources), (rule.to_globs, paths)):
        for selector in selectors:
            hit = (any(matches_any_glob(path, (selector,)) for path in listing)
                   if "*" in selector or "?" in selector else selector in listing)
            if not hit:
                unmatched.add(selector)
    return tuple(sorted(unmatched))


@lru_cache(maxsize=4096)
def _to_path(target: str, selectors: tuple[str, ...]) -> bool:
    return matches_any_glob(target, selectors)


def _python_import_spelling(ref: LayerRef) -> str:
    operand = ref.raw_operand
    if ref.site.form == "py-load":
        try:
            _, operand = json.loads(operand)
        except (TypeError, ValueError, RecursionError):
            return ""
    return operand.partition(".")[0] if isinstance(operand, str) else ""


def _resolve(rule: LayerRule, ref: LayerRef, candidates: set[LayerCandidate]) -> tuple[set[tuple[str, str]], bool]:
    if ref.lang == "python" and rule.to_external:
        if ref.site.provenance == "python-import-name":
            name = _python_import_spelling(ref)
            if not is_external_name("python", name):
                return set(), True
            return ({("external", name)} if name in rule.to_external else set()), False
    endpoints: set[tuple[str, str]] = set()
    disjoint = False
    for candidate in candidates:
        kind, target = candidate.kind, candidate.target
        if kind in {"unknown", "unresolved"}:
            if candidate.owner_kind == "local_unknown_path" and rule.to_external:
                disjoint = True
            elif candidate.owner_kind in {"external", "unknown_external"} and rule.to_globs:
                disjoint = True
            else:
                return set(), True
        elif (kind == "path" and _to_path(target, rule.to_globs)) or (kind == "external" and target in rule.to_external):
            endpoints.add((kind, target))
        else:
            disjoint = True
    return endpoints, bool(endpoints and disjoint) or not candidates


def _reference_evidence(ref: LayerRef, owners: set[tuple[str, str]], multiple: bool) -> str:
    evidence = f"{ref.site.form} operand {ref.raw_operand!r}"
    if owners:
        label = "possible owners" if multiple else "owner"
        evidence += f", {label}: " + ", ".join(f"{kind} {owner!r}" for kind, owner in sorted(owners))
    if ref.site.provenance:
        evidence += f" ({ref.site.provenance})"
    return evidence


def transport_layer_key(key: LayerKey, unique_rename_pairs: Mapping[str, str]) -> LayerKey:
    return replace(
        key, source=unique_rename_pairs.get(key.source, key.source),
        target=unique_rename_pairs.get(key.target, key.target) if key.kind == "path" else key.target,
    )


def evaluate_layers(
    measurement: LayerMeasurement, baseline_edges: frozenset[LayerKey], *,
    waivers: Sequence[object] = (), include_policy_state: bool = True,
    baseline_line_map: Mapping[LayerKey, int] | None = None, as_of: str | None = None,
) -> list[Finding]:
    """Evaluate measured permission sets. Stale debt requires a complete proposed measurement."""
    rules = {rule.id: rule for rule in measurement.active_rules}
    findings: list[Finding] = []
    for err in measurement.input_errors:
        symbol = compact_json((err.rule_id, err.lang, err.input_path, err.cause))
        detail = err.cause if err.line else f"file-level error ({err.cause})"
        if err.detail:
            detail += f": {err.detail}"
        rule = rules.get(err.rule_id)
        if rule is not None:
            detail += f". {rule.reason}"
        findings.append(Finding(
            "HARD FAIL", LAYER_RULE_INTEGRITY, err.input_path, err.line or 1,
            symbol, "valid layer input", err.cause, detail, anchor=symbol,
        ))
    coverage, errors = parse_layer_waivers(
        measurement.active_rules, baseline_edges, waivers, omitted_rules=measurement.omitted_rules,
    )
    for error in errors:
        findings.append(Finding(
            "HARD FAIL", "goodfence-baseline-invalid", WAIVERS_REL, 1, error, "valid exact layer waiver", error,
        ))
    if errors:
        coverage.clear()
    today = date.fromisoformat(as_of) if as_of is not None else date.today()
    allowed = set()
    for key, (wid, expiry, index) in sorted(coverage.items()):
        anchor = f"{index}\x00{wid}"
        if expiry < today:
            findings.append(Finding(
                "HARD FAIL", "goodfence-waiver-expired", WAIVERS_REL, 1, wid, f">= {today.isoformat()}",
                expiry.isoformat(), "expired layer waiver: re-tighten or renew", anchor=anchor,
            ))
            continue
        allowed.add(key)
        if include_policy_state and measurement.status == "complete" and key not in measurement.edges:
            findings.append(Finding(
                "WARN", "goodfence-waiver-unused", WAIVERS_REL, 1, wid, "matching finding", "0 matches",
                f"unused waiver {wid!r} for {layer_finding_rule(key)} (expires {expiry.isoformat()})", anchor=anchor,
            ))
    if measurement.status == "invalid" or measurement.input_errors:
        return sorted(findings, key=Finding.sort_key)

    for key in sorted(measurement.edges - baseline_edges - allowed):
        record = measurement.edge_records[key]
        site = min(record.sites, key=_site_order)
        symbol = key.canonical_json()
        unresolved = key.kind == "unresolved"
        reason = rules[key.rule].reason
        repair = "Resolve the dependency to a permitted owner." if unresolved else "Use a permitted dependency."
        findings.append(Finding(
            "HARD FAIL", layer_finding_rule(key), site.file, site.line, symbol,
            "resolved" if unresolved else "absent", "unresolved" if unresolved else "present",
            f"{reason} {record.evidence or key.target}. {repair}", anchor=symbol,
        ))
    if include_policy_state:
        lines = baseline_line_map or {}
        for key in layer_stale_keys(measurement, baseline_edges):
            symbol = key.canonical_json()
            rule = rules.get(key.rule)
            reason = f"{rule.reason} " if rule else ""
            findings.append(Finding(
                "HARD FAIL", LAYER_RULE_STALE, BASELINE_REL, lines.get(key, 1), symbol,
                "present", "absent", f"{reason}This layer edge is absent. Run goodfence accept.", anchor=symbol,
            ))
    return sorted(findings, key=Finding.sort_key)


def layer_stale_keys(measurement: LayerMeasurement, baseline_edges: frozenset[LayerKey]) -> tuple[LayerKey, ...]:
    """Expose baseline-dependent stale keys alongside the frozen, policy-independent report."""
    if measurement.status != "complete":
        return ()
    return tuple(sorted(baseline_edges - measurement.edges))
