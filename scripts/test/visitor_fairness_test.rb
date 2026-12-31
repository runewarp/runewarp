# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/visitor_fairness"

class VisitorFairnessTest < Minitest::Test
  def test_percentiles_exclude_failures_and_count_every_first_attempt
    failure = {"delay_ms" => 5, "ttfb_ms" => {"Err" => "first byte: timeout"}}
    rows = 100.downto(1).map { |ms| {"delay_ms" => 1, "ttfb_ms" => {"Ok" => ms}} }
    report = VisitorFairness.probes(rows + [failure])
    assert_equal 101, report[:attempts]
    assert_equal 100, report[:successes]
    assert_equal [50, 99], report[:ttfb_ms]
    assert_equal [1, 1, 5], report[:delay_ms]
    assert_equal({"first byte: timeout" => 1}, report[:errors])
    assert_equal "100/101, p50/p99 50.000/99.000 ms", VisitorFairness.result(report)
    failed = VisitorFairness.probes([failure])
    assert_equal [nil, nil], failed[:ttfb_ms]
    assert_equal "0/1, p50/p99 undefined", VisitorFairness.result(failed)
  end

  def test_size_waiter_rate_from_observed_pending_capacity
    assert_equal 634, VisitorFairness.waiter_rate(3384)
    assert_equal 6, VisitorFairness.waiter_rate(32)
    assert_equal 768, VisitorFairness.waiter_rate(4096)
  end
end
