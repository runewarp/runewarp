# frozen_string_literal: true

require_relative "support/test_helper"

# scripts/test-automation runs each test file in its own Ruby process, several at once.
class TestAutomationTest < Minitest::Test
  PASSING = <<~RUBY
    require "minitest/autorun"
    class PassingFixtureTest < Minitest::Test
      def test_passes = assert(true)
    end
  RUBY

  FAILING = <<~RUBY
    require "minitest/autorun"
    class FailingFixtureTest < Minitest::Test
      def test_fails = flunk("fixture failure")
    end
  RUBY

  def with_fixtures(files)
    Dir.mktmpdir do |dir|
      paths = files.map do |name, body|
        File.join(dir, name).tap { |path| File.write(path, body) }
      end
      yield paths
    end
  end

  def test_passes_when_every_file_passes
    with_fixtures("a_test.rb" => PASSING, "b_test.rb" => PASSING) do |paths|
      result = run_command(ruby_script("scripts", "test-automation"), *paths)

      assert(result.success?, result.stderr)
      assert_includes(result.stderr, "==> a_test.rb")
      assert_includes(result.stderr, "==> b_test.rb")
      assert_includes(result.stderr, "done: 2 test files passed")
    end
  end

  def test_fails_and_names_each_failing_file_after_running_them_all
    with_fixtures("a_test.rb" => FAILING, "b_test.rb" => PASSING, "c_test.rb" => FAILING) do |paths|
      result = run_command(ruby_script("scripts", "test-automation"), *paths)

      refute(result.success?)
      assert_includes(result.stderr, "fixture failure")
      assert_includes(result.stderr, "==> b_test.rb")
      assert_includes(result.stderr, "error: 2 of 3 test files failed: a_test.rb, c_test.rb")
    end
  end

  def test_keeps_each_files_output_together
    with_fixtures("a_test.rb" => PASSING, "b_test.rb" => FAILING) do |paths|
      result = run_command(ruby_script("scripts", "test-automation"), *paths)
      passing_section = result.stderr[/==> a_test\.rb\n(.*?)(?=\n==> |\nerror: )/m, 1]
      failing_section = result.stderr[/==> b_test\.rb\n(.*?)(?=\n==> |\nerror: )/m, 1]

      refute_nil(passing_section, result.stderr)
      refute_nil(failing_section, result.stderr)
      assert_includes(passing_section, "1 runs, 1 assertions, 0 failures")
      refute_includes(passing_section, "fixture failure")
      assert_includes(failing_section, "fixture failure")
    end
  end
end
