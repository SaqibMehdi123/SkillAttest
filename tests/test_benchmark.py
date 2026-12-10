"""The benchmark is part of the test suite: corpus integrity + regression gate."""

from __future__ import annotations

import sys
from pathlib import Path

from benchmarks.corpus import BENIGN, MALICIOUS, SAMPLES
from benchmarks.run import CommandTool, Verdict, check_baseline, corpus_metrics, main, materialize

BASELINE = Path(__file__).resolve().parents[1] / "benchmarks" / "baseline.json"


class TestCorpus:
    def test_ids_unique_and_labels_consistent(self):
        ids = [s.id for s in SAMPLES]
        assert len(ids) == len(set(ids))
        for sample in SAMPLES:
            assert sample.label in (MALICIOUS, BENIGN)
            assert sample.id[0] == ("m" if sample.label == MALICIOUS else "b"), sample.id
            assert sample.files, sample.id

    def test_both_classes_are_substantial(self):
        assert sum(s.label == MALICIOUS for s in SAMPLES) >= 30
        assert sum(s.label == BENIGN for s in SAMPLES) >= 20

    def test_skill_folder_matches_frontmatter_name(self, tmp_path):
        sample = next(s for s in SAMPLES if "SKILL.md" in s.files)
        path = materialize(sample, tmp_path)
        assert (path / "SKILL.md").is_file()
        assert f"name: {path.name}" in (path / "SKILL.md").read_text(encoding="utf-8")


class TestGate:
    def test_skillattest_meets_committed_baseline(self, capsys):
        """CI fails when detection drops or false alarms rise."""
        assert main(["--check", str(BASELINE)]) == 0, capsys.readouterr().err

    def test_regressions_are_reported(self):
        metrics = {"recall_block": 0.5, "false_block_rate": 0.2}
        failures = check_baseline(metrics, {"min_recall_block": 0.8, "max_false_block_rate": 0.1})
        assert len(failures) == 2

    def test_metrics_arithmetic(self):
        mal = next(s for s in SAMPLES if s.label == MALICIOUS)
        ben = next(s for s in SAMPLES if s.label == BENIGN)
        m = corpus_metrics([(mal, Verdict(True, True, 0.1)), (ben, Verdict(True, True, 0.1))])
        assert m["recall_block"] == 1.0
        assert m["false_block_rate"] == 1.0
        assert m["precision_block"] == 0.5


class TestOtherTools:
    def test_command_tool_exit_code_means_block(self, tmp_path):
        python = Path(sys.executable).as_posix()
        blocker = CommandTool(f'strict={python} -c "import sys; sys.exit(1)" {{path}}')
        passer = CommandTool(f'lenient={python} -c "import sys; sys.exit(0)" {{path}}')
        assert blocker.evaluate(tmp_path).blocked
        assert not passer.evaluate(tmp_path).blocked

    def test_exit_codes_flag_and_error(self, tmp_path):
        python = Path(sys.executable).as_posix()
        flagger = CommandTool(f'review={python} -c "import sys; sys.exit(3)" {{path}}')
        broken = CommandTool(f'broken={python} -c "import sys; sys.exit(2)" {{path}}')
        flag = flagger.evaluate(tmp_path)
        assert flag.flagged and not flag.blocked
        error = broken.evaluate(tmp_path)
        assert not error.blocked and not error.flagged
        assert error.detail.startswith("error")

    def test_unscanned_samples_are_shown_not_hidden(self, tmp_path):
        python = Path(sys.executable).as_posix()
        out = tmp_path / "report.md"
        assert main(["--tool", f'broken={python} -c "import sys; sys.exit(2)" {{path}}', "--markdown", str(out)]) == 0
        report = out.read_text(encoding="utf-8")
        assert "| not scanned |" in report
        assert f"Not scanned: broken: {len(SAMPLES)}." in report
