# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

# The release source decides its contract generation, and its version decides whether the
# units are required, so losing packaging/systemd can't pass as an older release.
class ReleaseContractTest < Minitest::Test
  UNITS = Runewarp::ReleaseContract::SYSTEMD_UNITS

  def setup
    @source = Dir.mktmpdir("release-contract-test")
  end

  def teardown
    FileUtils.rm_rf(@source)
  end

  def write_source(version, units: UNITS)
    File.write(File.join(@source, "Cargo.toml"), "[package]\nname = \"runewarp\"\nversion = \"#{version}\"\n")
    return if units.empty?

    dir = File.join(@source, "packaging", "systemd")
    FileUtils.mkdir_p(dir)
    units.each { |unit| File.write(File.join(dir, unit), "[Unit]\nDescription=#{unit}\n") }
  end

  def test_a_release_before_the_units_follows_the_base_contract
    write_source("0.3.2", units: [])

    contract = Runewarp::ReleaseContract.for_source(@source)
    assert_equal(:base, contract.generation)
    refute(contract.systemd_units?)
  end

  def test_a_unit_bearing_source_carries_both_units
    write_source("0.4.0")

    contract = Runewarp::ReleaseContract.for_source(@source)
    assert_equal(:systemd_units, contract.generation)
    assert_equal(UNITS, contract.systemd_units.keys)
  end

  def test_a_source_from_the_first_unit_bearing_version_must_have_the_units
    %w[0.4.0-dev 0.4.0 1.0.0].each do |version|
      write_source(version, units: [])

      error = assert_raises(Runewarp::Error) { Runewarp::ReleaseContract.for_source(@source) }
      assert_includes(error.message, "packaging/systemd is required from 0.4.0 on, but #{version} has none")
    end
  end

  def test_a_source_missing_one_unit_fails
    write_source("0.4.0", units: UNITS.first(1))

    error = assert_raises(Runewarp::Error) { Runewarp::ReleaseContract.for_source(@source) }
    assert_includes(error.message, "packaging/systemd is missing #{UNITS.last}")
  end
end
