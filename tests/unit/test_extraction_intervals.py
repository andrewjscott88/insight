"""Uncertainty is shown without changing the existing precision/recall regression gate."""

from __future__ import annotations

import pytest
from scripts.benchmark_extraction import TOLERANCE, Counts, Result, markdown, regressions, wilson_interval


def test_wilson_intervals_keep_uncertainty_for_perfect_small_samples() -> None:
    assert wilson_interval(1, 1) == pytest.approx((0.20654931437723745, 1.0))
    assert wilson_interval(100, 100) == pytest.approx((0.9630065017930143, 1.0))
    assert wilson_interval(0, 100) == pytest.approx((0.0, 0.03699349820698568))
    assert wilson_interval(50, 100) == pytest.approx((0.4038315303659956, 0.5961684696340044))


def test_zero_denominator_is_not_an_observed_perfect_score() -> None:
    assert wilson_interval(0, 0) is None
    report = markdown(Result(per_kind={'md5': Counts()}), [])
    assert 'n/a (no observations)' in report
    assert 'not independent reports' in report


@pytest.mark.parametrize(('successes', 'total'), [(-1, 4), (5, 4), (0, -1), (1, 0)])
def test_invalid_counts_are_rejected(successes: int, total: int) -> None:
    with pytest.raises(ValueError, match='Success count'):
        wilson_interval(successes, total)


def test_report_uses_each_metrics_own_denominator() -> None:
    report = markdown(Result(per_kind={'sha256': Counts(tp=3, fp=1, fn=2)}), [])
    assert '| sha256 | 3 | 1 | 2 | 75.0% | 30.1%–95.4% | 60.0% | 23.1%–88.2% |' in report
    assert '| overall |' in report
    assert '95% Wilson' in report


def test_intervals_do_not_relax_the_existing_one_point_regression_gate() -> None:
    assert TOLERANCE == 0.01
    baseline = {'md5': {'precision': 1.0, 'recall': 1.0}}
    assert regressions({'md5': {'precision': 0.989, 'recall': 1.0}}, baseline)
    assert regressions({'md5': {'precision': 1.0, 'recall': 0.989}}, baseline)
    assert not regressions({'md5': {'precision': 0.99, 'recall': 0.99}}, baseline)
