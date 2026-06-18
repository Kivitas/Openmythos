from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mistral_scanner.engine import SEVERITY_ORDER, scan_path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", default="benchmarks/real_security_benchmark.jsonl")
    parser.add_argument("--out", default="benchmarks/results/latest_metrics.json")
    args = parser.parse_args()

    cases = [json.loads(line) for line in Path(args.cases).read_text(encoding="utf-8").splitlines() if line.strip()]
    tmp = Path(tempfile.mkdtemp(prefix="openmythos_eval_"))
    try:
        for index, case in enumerate(cases):
            path = tmp / case.get("filename", f"case_{index}.py")
            path.write_text(case["text"], encoding="utf-8")
        findings = scan_path(tmp, use_cache=False)
        by_file: dict[str, list] = {}
        for finding in findings:
            by_file.setdefault(finding.file, []).append(finding)
        tp = fp = fn = tn = 0
        case_results = []
        for index, case in enumerate(cases):
            case_file = case.get("filename", f"case_{index}.py")
            matches = by_file.get(case_file, [])
            vulnerable = bool(case.get("vulnerable", True))
            expected_category = case.get("expected_category")
            expected_title = str(case.get("expected_title_contains", "")).lower()
            expected_min = case.get("expected_min_severity", "info")
            matched = False
            if vulnerable:
                for finding in matches:
                    title_ok = not expected_title or expected_title in finding.title.lower()
                    category_ok = not expected_category or finding.category == expected_category
                    severity_ok = SEVERITY_ORDER[finding.severity] <= SEVERITY_ORDER[expected_min]
                    if title_ok and category_ok and severity_ok:
                        matched = True
                        break
                if matched:
                    tp += 1
                else:
                    fn += 1
            else:
                meaningful = [f for f in matches if f.severity in {"critical", "high", "medium"}]
                matched = not meaningful
                if matched:
                    tn += 1
                else:
                    fp += 1
            status = "PASS" if matched else "FAIL"
            case_results.append({
                "id": case.get("id", case_file),
                "status": status,
                "finding_count": len(matches),
                "matched_titles": [f.title for f in matches[:5]],
            })
            print(f"{case.get('id', case_file)}: {status}")
        total = len(cases)
        precision = tp / (tp + fp) if (tp + fp) else 1.0
        recall = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        payload = {
            "benchmark": str(Path(args.cases)),
            "total_cases": total,
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "true_negative": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "sources": "benchmarks/real_sources.json",
            "case_results": case_results,
        }
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps({k: payload[k] for k in ("precision", "recall", "f1", "true_positive", "false_positive", "false_negative", "true_negative")}, indent=2))
        raise SystemExit(0 if fn == 0 else 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
