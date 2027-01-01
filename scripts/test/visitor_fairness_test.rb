# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/visitor_fairness"

class VisitorFairnessTest < Minitest::Test
  def test_report_counts_rejections_after_the_last_scrape
    Dir.mktmpdir do |root|
      save = ->(name, data) { File.write("#{root}/#{name}.json", JSON.generate(data)) }
      save.call("relay-0.counts", {"admission_by_limit" => [1, 2, 0, 3, 4, 0, 0, 0, 0, 0, 0, 5],
                                 "admission_rejections" => 15, "relay_open_timeouts" => 0})
      save.call("waiters", [])
      sample = {"relay" => {}}
      %w[busy a b].each do |name|
        Dir.mkdir("#{root}/#{name}")
        File.write("#{root}/#{name}/endpoint.log", "Visitor capacity: max-visitor-streams=256")
        save.call("#{name}/endpoint.counts", {})
        sample[name] = {"runewarp_endpoint_visitor_credit_available" => 256, "runewarp_endpoint_stream_handlers_active" => 0}
      end
      %w[visitor_global visitor_source pending_stream_open active_routed_stream].each do |limit|
        sample["relay"][%(runewarp_relay_admission_in_use{limit="#{limit}"})] = 0
        sample["relay"][%(runewarp_relay_visitors_rejected_total{reason="admission_#{limit}"})] = 0
      end
      File.open("#{root}/samples.jsonl", "w") do |file|
        %w[idle loaded recovery].each do |phase|
          file.puts JSON.generate(sample.merge("phase" => phase))
          save.call(phase, [0, 1].map { |route| {"route" => route, "delay_ms" => 1, "ttfb_ms" => {"Ok" => 1}} })
        end
      end

      report = VisitorFairness.report(root)
      assert_equal({"visitor_global" => 1, "visitor_source" => 2}, report[:intake_drops])
      assert_equal 3, report[:pending_drops]
      assert_equal 4, report[:active_drops]
      assert_equal 5, report[:tunnel_pending_drops]
      assert_equal 15, report[:admission_rejections]

      # Earlier runs predate per-Tunnel admission.
      save.call("relay-0.counts", {"admission_by_limit" => [1, 2, 0, 3, 4, 0, 0, 0, 0, 0, 0],
                                 "admission_rejections" => 10, "relay_open_timeouts" => 0})
      baseline = VisitorFairness.report(root)
      assert_equal 3, baseline[:pending_drops]
      assert_equal 4, baseline[:active_drops]
      assert_equal 0, baseline[:tunnel_pending_drops]
      assert_equal 10, baseline[:admission_rejections]
    end
  end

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
