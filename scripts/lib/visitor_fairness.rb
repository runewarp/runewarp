# frozen_string_literal: true

require "json"

module VisitorFairness
  # Target 15/16 of the pending pool with five-second opens.
  def self.waiter_rate(limit)
    limit * 15 / (16 * 5)
  end

  def self.probes(rows)
    outcomes = rows.map { |row| row.fetch("ttfb_ms") }
    successes = outcomes.map { |outcome| outcome["Ok"] }.compact
    errors = Hash.new(0)
    outcomes.each { |outcome| errors[outcome.fetch("Err")] += 1 unless outcome.key?("Ok") }
    delays = rows.map { |row| row.fetch("delay_ms") }
    {attempts: rows.size, successes: successes.size, ttfb_ms: percentiles(successes),
     delay_ms: percentiles(delays) + [delays.max], errors: errors}
  end

  # Match the Visitor capacity benchmark's lower order statistic.
  def self.percentiles(values)
    sorted = values.sort
    [50, 99].map { |p| sorted[(sorted.size - 1) * p / 100] }
  end

  def self.result(row)
    times = row[:successes].zero? ? "undefined" : format("%.3f/%.3f ms", *row[:ttfb_ms])
    "#{row[:successes]}/#{row[:attempts]}, p50/p99 #{times}"
  end

  def self.report(root)
    read = ->(path) { JSON.parse(File.read("#{root}/#{path}.json")) }
    samples = File.foreach("#{root}/samples.jsonl").map { |line| JSON.parse(line) }
    counts = read.call("relay-0.counts")
    # The last scrape includes the loaded window. Shutdown counts cover the final scrape gap.
    drops = %w[visitor_global visitor_source pending_stream_open active_routed_stream].to_h do |reason|
      [reason, samples.last.fetch("relay").fetch(%(runewarp_relay_visitors_rejected_total{reason="admission_#{reason}"}))]
    end
    endpoints = %w[busy a b].to_h do |name|
      log = File.read("#{root}/#{name}/endpoint.log")
      budget = Integer(log[/Visitor capacity: max-visitor-streams=(\d+)/, 1])
      data = read.call("#{name}/endpoint.counts")
      [name, data.slice("actual_guard_resets", "backend_connect_errors", "established_tunnel_connections").merge("budget" => budget)]
    end
    report = {endpoints: endpoints, intake_drops: drops.slice("visitor_global", "visitor_source"),
              pending_drops: drops.fetch("pending_stream_open"), active_drops: drops.fetch("active_routed_stream"),
              waiters: probes(read.call("waiters")), open_timeouts: counts.fetch("relay_open_timeouts"),
              admission_rejections: counts.fetch("admission_rejections")}
    %w[idle loaded recovery].each do |phase|
      window = samples.select { |s| s.fetch("phase") == phase }
      rows = read.call(phase).group_by { |r| r.fetch("route") }
      report[phase] = {a: probes(rows.fetch(0)), b: probes(rows.fetch(1)), samples: window.size,
                       occupancy: occupancy(window)}
    end
    report
  end

  def self.occupancy(window)
    raise "Missing window samples" if window.empty?
    ranges = {}
    %w[visitor_global pending_stream_open active_routed_stream].each do |limit|
      ranges[limit] = window.map { |s| s.fetch("relay").fetch(%(runewarp_relay_admission_in_use{limit="#{limit}"})) }.minmax
    end
    %w[busy a b].each do |name|
      ranges["#{name}_credit"] = window.map { |s| s.fetch(name).fetch("runewarp_endpoint_visitor_credit_available") }.minmax
    end
    ranges["busy_handlers"] = window.map { |s| s.fetch("busy").fetch("runewarp_endpoint_stream_handlers_active") }.minmax
    ranges
  end
end
