# frozen_string_literal: true

require_relative "support/test_helper"
require_relative "../lib/runewarp"

# The release source decides its contract generation, and its version decides whether the
# units and both license files are required, so losing either can't pass as an older release.
class ReleaseContractTest < Minitest::Test
  UNITS = Runewarp::ReleaseContract::SYSTEMD_UNITS

  def setup
    @source = Dir.mktmpdir("release-contract-test")
  end

  def teardown
    FileUtils.rm_rf(@source)
  end

  def write_source(version, units: UNITS, licenses: %w[LICENSE-APACHE LICENSE-MIT])
    File.write(File.join(@source, "Cargo.toml"), "[package]\nname = \"runewarp\"\nversion = \"#{version}\"\n")
    licenses.each { |name| File.write(File.join(@source, name), "#{name} text\n") }
    return if units.empty?

    dir = File.join(@source, "packaging", "systemd")
    FileUtils.mkdir_p(dir)
    units.each { |unit| File.write(File.join(dir, unit), "[Unit]\nDescription=#{unit}\n") }
  end

  def test_a_release_before_the_units_follows_the_base_contract
    write_source("0.3.2", units: [], licenses: %w[LICENSE])

    contract = Runewarp::ReleaseContract.for_source(@source)
    assert_equal(:base, contract.generation)
    refute(contract.systemd_units?)
    assert_equal("Apache-2.0", contract.license)
    assert_equal({ "LICENSE" => "LICENSE text\n" }, contract.license_files)
  end

  def test_a_unit_bearing_source_before_the_dual_license_carries_both_units_and_one_license
    write_source("0.3.2", licenses: %w[LICENSE])

    contract = Runewarp::ReleaseContract.for_source(@source)
    assert_equal(:systemd_units, contract.generation)
    assert_equal(UNITS, contract.systemd_units.keys)
    assert_equal("Apache-2.0", contract.license)
    assert_equal(%w[LICENSE], contract.license_files.keys)
  end

  def test_a_dual_licensed_source_carries_both_license_files_and_both_units
    %w[0.4.0-dev 0.4.0 1.0.0].each do |version|
      write_source(version)

      contract = Runewarp::ReleaseContract.for_source(@source)
      assert_equal(:dual_license, contract.generation)
      assert_equal(UNITS, contract.systemd_units.keys)
      assert_equal("MIT OR Apache-2.0", contract.license)
      assert_equal({ "LICENSE-APACHE" => "LICENSE-APACHE text\n", "LICENSE-MIT" => "LICENSE-MIT text\n" }, contract.license_files)
    end
  end

  def test_a_source_with_a_lost_partial_or_mixed_license_set_fails
    [
      ["0.4.0-dev", %w[LICENSE]],
      ["0.4.0", []],
      ["0.4.0", %w[LICENSE-APACHE]],
      ["0.4.0", %w[LICENSE-MIT]],
      ["0.4.0", %w[LICENSE LICENSE-APACHE LICENSE-MIT]],
      ["0.3.2", []],
      ["0.3.2", %w[LICENSE LICENSE-MIT]]
    ].each do |version, licenses|
      FileUtils.rm_f(Dir.glob(File.join(@source, "LICENSE*")))
      write_source(version, licenses: licenses)

      error = assert_raises(Runewarp::Error, "#{version} with #{licenses}") { Runewarp::ReleaseContract.for_source(@source) }
      expected = version == "0.3.2" ? "LICENSE" : "LICENSE-APACHE, LICENSE-MIT"
      assert_includes(error.message, "#{version} must hold exactly #{expected}, found #{licenses.empty? ? 'none' : licenses.join(', ')}")
    end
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
