"""Check that every design and edge case has a maintained acceptance route."""

import ast
from pathlib import Path
import re

from dss_client.policy.config import load_yaml


ROOT = Path(__file__).resolve().parents[2]
DESIGN = ROOT / "docs/DSS_开发设计方案_V1.2.md"
PLAN = ROOT / "docs/plans/2026-11-30-dss-v1.2-development.md"
MATRIX = Path(__file__).with_name("cases.yaml")


def _case_rows(document, suites):
    ids = re.findall(rf"^\| ([{suites}]\d{{2}}) \|", document, re.MULTILINE)
    assert len(set(ids)) == len(ids), "duplicate case rows"
    return set(ids)


def _section(document, start, end):
    return document.split("\n" + start, 1)[1].split("\n" + end, 1)[0]


def _references(value, prefixes="FSE"):
    result = set()
    pattern = rf"([{prefixes}])(\d{{2}})(?:–([{prefixes}])(\d{{2}}))?"
    for suite, start, end_suite, end in re.findall(pattern, value):
        assert not end_suite or end_suite == suite, value
        assert int(start) <= int(end or start), value
        result.update(f"{suite}{number:02d}" for number in range(int(start), int(end or start) + 1))
    return result


def _owners(plan):
    ownership = plan.split("\n### 6.5 ", 1)[1]
    owners = {}
    for task, case_list in re.findall(r"^\| (T\d{2}) \| ([FSE][^|]+) \|", ownership, re.MULTILINE):
        for case in _references(case_list):
            assert case not in owners, case
            owners[case] = task
    return owners


def _matrix():
    matrix = load_yaml(MATRIX.read_text(encoding="utf-8"))
    assert set(matrix) == {"design_revision", "cases"}
    assert matrix["design_revision"] == "1.2"
    return matrix["cases"]


def test_every_design_and_edge_case_has_one_owner():
    design = DESIGN.read_text(encoding="utf-8")
    plan = PLAN.read_text(encoding="utf-8")
    cases = _matrix()
    assert set(cases) == _case_rows(plan, "FSE")
    assert {case for case in cases if case[0] in "FS"} == _case_rows(design, "FS")
    assert {case: entry["owner"] for case, entry in cases.items()} == _owners(plan)


def test_acceptance_entries_reference_existing_checks():
    plan = PLAN.read_text(encoding="utf-8")
    criteria = {case: (steps.strip(), expected.strip()) for case, steps, expected in re.findall(
        r"^\| ([FSE]\d{2}) \| [^|]+ \| ([^|]+) \| ([^|]+) \|$", plan, re.MULTILINE,
    )}
    for case, entry in _matrix().items():
        assert set(entry) == {"owner", "scenarios"}, case
        scenarios = entry["scenarios"]
        assert isinstance(scenarios, tuple) and scenarios, case
        names = [scenario["id"] for scenario in scenarios]
        assert names[0] == "design" and len(names) == len(set(names)), case
        assert (scenarios[0]["steps"], scenarios[0]["expected"]) == criteria[case], case
        assert scenarios[0]["checks"], case
        for scenario in scenarios:
            fields = {"id", "environment", "steps", "expected"}
            assert fields <= set(scenario) <= fields | {"checks"}, (case, scenario["id"])
            assert all(isinstance(scenario[key], str) and scenario[key].strip() for key in fields), case
            paths = scenario.get("checks", ())
            assert isinstance(paths, tuple) and len(paths) == len(set(paths)), case
            for check in paths:
                filename, _, node = check.partition("::")
                path = Path(filename)
                assert not path.is_absolute() and ".." not in path.parts, (case, check)
                assert path.suffix == ".py" and path.name.startswith(("test_", "run_")), (case, check)
                assert (ROOT / path).is_file(), (case, check)
                if node:
                    functions = ast.parse((ROOT / path).read_text(encoding="utf-8")).body
                    assert node.startswith("test_") and any(
                        isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and function.name == node
                        for function in functions
                    ), (case, check)


def test_design_chapters_and_functional_requirements_are_mapped():
    design = DESIGN.read_text(encoding="utf-8")
    plan = PLAN.read_text(encoding="utf-8")
    chapters = {int(n) for n in re.findall(r"^## (\d+)\. ", design, re.MULTILINE)}
    subchapters = set(re.findall(r"^### (\d+\.\d+) ", design, re.MULTILINE))
    mappings = _section(plan, "### 6.1 ", "### 6.2 ")
    chapter_rows = re.findall(r"^\| §(\d+)(?:–(\d+))? [^|]+\| ([^|]+) \|$", mappings, re.MULTILINE)
    mapped = []
    for first, last, text in chapter_rows:
        row_chapters = range(int(first), int(last or first) + 1)
        mapped.extend(row_chapters)
        assert set(re.findall(r"(?<!本文 )§(\d+\.\d+)", text)) == {
            s for s in subchapters if int(s.split(".")[0]) in row_chapters
        }
    assert len(mapped) == len(chapters) and set(mapped) == chapters

    tasks = set(re.findall(r"^\| P\d-(T\d{2}) · ", plan, re.MULTILINE))
    stages = set(re.findall(r"^\| (P\d) → ", plan, re.MULTILINE))
    requirements = _section(plan, "### 6.3 ", "### 6.4 ")
    rows = re.findall(r"^\| (R\d{2}) \| (§[^|]+) \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$", requirements, re.MULTILINE)
    assert len(rows) == len(re.findall(r"^\| R\d{2} \|", requirements, re.MULTILINE))
    assert {row[0] for row in rows} == _references(mappings, "R")
    assert len(rows) == len({row[0] for row in rows})
    cases = _case_rows(plan, "FSE")
    covered_cases, covered_tasks = set(), set()
    for requirement, _, expected, owners, evidence in rows:
        row_tasks = set(re.findall(r"T\d{2}", owners))
        row_stages = set(re.findall(r"P\d", owners))
        row_cases = _references(evidence)
        assert expected.strip() and row_tasks and row_stages and row_cases, requirement
        assert row_tasks <= tasks and row_stages <= stages and row_cases <= cases, requirement
        covered_cases.update(row_cases)
        covered_tasks.update(row_tasks)
    assert covered_tasks == tasks and covered_cases == cases


def test_tasks_have_explicit_stage_and_handoff_gates():
    plan = PLAN.read_text(encoding="utf-8")
    cases = _case_rows(plan, "FSE")
    tasks = re.findall(r"^\| (P\d)-(T\d{2}) · [^|]+\| ([^|]+) \| ([^|]+) \| ([^|]+) \|$", plan, re.MULTILINE)
    handoff = _section(plan, "### 4.1 ", "### 4.2 ")
    handoffs = re.findall(r"^\| (T\d{2}) \| ([^|]+) \| ([^|]+) \|$", handoff, re.MULTILINE)
    assert len(tasks) == len(handoffs) == len({row[1] for row in tasks})
    assert {row[0] for row in handoffs} == {row[1] for row in tasks}

    gates = re.findall(r"^\| (P\d) → (P\d|发布) · [^|]+\| ([^|]+) \| ([^|]+) \| ([^|]+) \|$", plan, re.MULTILINE)
    order = [gate[0] for gate in gates]
    assert len(order) == len(set(order)) and set(order) == {task[0] for task in tasks}
    assert [row[1] for row in gates] == order[1:] + ["发布"]
    assert all(_references(row[3]) <= cases for row in gates)
    assert _references(gates[-1][3]) == cases

    managed = _section(plan, "### 4.3 ", "### 4.4 ")
    managed_gates = re.findall(r"^\| ([①②③④⑤]) (.*)$", managed, re.MULTILINE)
    assert [key for key, _ in managed_gates] == list("①②③④⑤")
    managed_cases = set().union(*(_references(row) for _, row in managed_gates))
    assert _references(next(row[3] for row in gates if row[0] == "P4")) <= managed_cases <= cases

    lifecycle = _section(plan, "### 4.4 ", "## 5. ")
    lifecycle_gates = re.findall(r"^\| T10\.(\d+) [^|]+\| ([^|]+) \| ([^|]+) \|$", lifecycle, re.MULTILINE)
    assert [number for number, _, _ in lifecycle_gates] == list("12345678")
    assert all(entry.strip() and _references(expected) for _, entry, expected in lifecycle_gates)
    lifecycle_cases = set().union(*(_references(expected) for _, _, expected in lifecycle_gates))
    assert {case for case, owner in _owners(plan).items() if owner == "T10"} <= lifecycle_cases <= cases


def test_capability_inventory_and_api_routes_match_the_design():
    design = DESIGN.read_text(encoding="utf-8")
    plan = PLAN.read_text(encoding="utf-8")
    capabilities = set()
    for row in _section(design, "### 6.1 ", "### 6.6 ").splitlines():
        if not row.startswith("| "):
            continue
        for expression in row.split("|")[2].strip().split(" / "):
            if "." in expression:
                first, *abbreviations = expression.split("/")
                capabilities.add(first)
                capabilities.update(first.rsplit(".", 1)[0] + "." + part for part in abbreviations)
    identifier = r"[a-z][a-z_]*(?:\.[a-z][a-z_]+)+"
    inventory = _section(plan, "## 3. ", "## 4. ")
    inventory_cells = "\n".join(row.split("|")[1] for row in inventory.splitlines() if row.startswith("| `"))
    listed = re.findall(rf"`({identifier})`", inventory_cells)
    registry = load_yaml((ROOT / "client/configs/capabilities.yaml").read_text(encoding="utf-8"))
    registered = [name for group in ("available", "hard_deny", "unsupported", "planned") for name in registry[group]]
    assert len(listed) == len(registered) == len(capabilities)
    assert set(listed) == set(registered) == capabilities

    route = r"`(GET|POST|PUT) (/api/v1/[^`]+)`"
    design_routes = re.findall(route, _section(design, "### 9.2 ", "### 9.3 "))
    plan_routes = re.findall(route, _section(plan, "### 2.4 ", "### 2.5 "))
    assert len(design_routes) == len(plan_routes) == len(set(design_routes))
    assert set(design_routes) == set(plan_routes)
