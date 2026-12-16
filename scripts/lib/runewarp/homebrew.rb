# frozen_string_literal: true

require "erb"
require "fileutils"
require "open3"

module Runewarp
  # Renders Formula/runewarp.rb from packaging/homebrew/runewarp.rb.erb and publishes
  # updates to the runewarp/homebrew-tap repository.
  module Homebrew
    TEMPLATE_PATH = "packaging/homebrew/runewarp.rb.erb"
    DEFAULT_TEMPLATE = File.expand_path("../../../#{TEMPLATE_PATH}", __dir__)
    HOMEPAGE = "https://runewarp.com"
    HEAD_URL = "https://github.com/runewarp/runewarp.git"
    # The archives the formula installs: its own fixed list, so a release that ships more
    # targets never changes the formula or its HEAD fixture.
    TARGETS = %w[aarch64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu].freeze
    # The first release whose Endpoint subcommand is `runewarp run`. Earlier releases named
    # it `serve`, so recovery renders for them leave the service out.
    SERVICE_SINCE = "0.4.0"
    FORMULA_REL_PATH = "Formula/runewarp.rb"
    COMMIT_AUTHOR_NAME = "runewarp[bot]"
    COMMIT_AUTHOR_EMAIL = "365396603+runewarp[bot]@users.noreply.github.com"
    TAP_README = <<~MARKDOWN
      # Runewarp Homebrew Tap

      Official Homebrew tap for [Runewarp](https://runewarp.com).

      ```sh
      brew install runewarp/tap/runewarp
      ```
    MARKDOWN

    module_function

    def render(version:, manifest_path:, url_base:, repo_root: File.expand_path("../../..", __dir__), template_path: DEFAULT_TEMPLATE)
      version_str = version.to_s.strip
      Core.die("version is required") if version_str.empty?
      base = url_base.to_s.strip.sub(%r{/+\z}, "")
      Core.die("url_base is required") if base.empty?

      checksums = parse_manifest(manifest_path, version_str)
      description = normalize_description(ReleaseArchives.cargo_description(repo_root))
      homepage = HOMEPAGE
      # Like the service, chosen by version: Publish renders from main's checkout.
      dual_license = ReleaseContract.dual_license?(version_str)
      head_url = HEAD_URL
      # Homebrew scans plain X.Y.Z from the tarball URL and rejects a redundant
      # `version` stanza under `brew audit --strict`; emit explicit `version` only
      # for non-X.Y.Z versions (such as `-dev` builds in PR archive checks).
      explicit_version = !version_str.match?(/\A\d+\.\d+\.\d+\z/)
      endpoint_service = ReleaseContract.since?(version_str, SERVICE_SINCE)

      macos_arm_archive = ReleaseArchives.archive_name(version_str, "aarch64-apple-darwin")
      linux_arm_archive = ReleaseArchives.archive_name(version_str, "aarch64-unknown-linux-gnu")
      linux_intel_archive = ReleaseArchives.archive_name(version_str, "x86_64-unknown-linux-gnu")

      macos_arm_url = "#{base}/#{macos_arm_archive}"
      macos_arm_sha256 = checksums.fetch(macos_arm_archive)
      linux_arm_url = "#{base}/#{linux_arm_archive}"
      linux_arm_sha256 = checksums.fetch(linux_arm_archive)
      linux_intel_url = "#{base}/#{linux_intel_archive}"
      linux_intel_sha256 = checksums.fetch(linux_intel_archive)

      template = File.read(template_path, encoding: "utf-8")
      ERB.new(template, trim_mode: "-").result(binding)
    end

    def normalize_description(raw)
      desc = raw.to_s.strip
      desc = desc.sub(/\ARunewarp\s+is\s+(?:an?\s+)?/i, "")
      desc = desc.sub(/\ARunewarp\s+/i, "")
      desc = desc.sub(/\A(?:a|an|the)\s+/i, "")
      desc = desc.sub(/\.+\z/, "").strip
      if desc.length > 80
        desc = desc.sub(/\bfor securely exposing\b/, "for exposing")
        desc = desc.sub(/\s+connections\z/, "")
      end
      if desc.length > 80
        desc = desc[0, 80].sub(/\s+\S*\z/, "").strip
      end
      Core.die("Cargo.toml description produced an empty Homebrew desc") if desc.empty?

      desc[0].upcase + desc[1..]
    end

    def parse_manifest(manifest_path, version, targets: TARGETS)
      Core.die("manifest #{manifest_path} is missing") unless File.file?(manifest_path.to_s)

      entries = {}
      File.readlines(manifest_path, chomp: true, encoding: "utf-8").each do |line|
        next if line.strip.empty?

        match = line.match(/\A(\h{64})  (\S+)\z/)
        Core.die("invalid manifest line in #{manifest_path}: #{line.inspect}") unless match

        digest, name = match.captures
        Core.die("duplicate manifest entry for #{name}") if entries.key?(name)
        entries[name] = digest
      end

      targets.each_with_object({}) do |target, result|
        archive = ReleaseArchives.archive_name(version, target)
        digest = entries[archive]
        Core.die("manifest #{manifest_path} is missing #{archive}") if digest.nil?

        result[archive] = digest
      end
    end

    def extract_formula_version(content)
      top_level = content.scan(/^  version\s+["']([^"']+)["']/).flatten.uniq
      Core.die("ambiguous version stanzas in #{FORMULA_REL_PATH}") if top_level.length > 1
      return top_level.first if top_level.length == 1

      from_urls = content.scan(%r{runewarp-([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)-(?:aarch64-apple-darwin|aarch64-unknown-linux-gnu|x86_64-unknown-linux-gnu)\.tar\.gz}).flatten.uniq
      Core.die("ambiguous archive versions in #{FORMULA_REL_PATH}") if from_urls.length > 1
      return from_urls.first if from_urls.length == 1

      nil
    end

    def publish!(tap_dir:, version:, manifest_path:, url_base:, repo_root: File.expand_path("../../..", __dir__), template_path: DEFAULT_TEMPLATE, dry_run: false, push: true)
      version_str = version.to_s.strip
      Core.die("tap_dir #{tap_dir} is not a directory") unless File.directory?(tap_dir.to_s)
      Core.die("tap_dir #{tap_dir} is not a git repository") unless git_succeeds?(tap_dir, "rev-parse", "--git-dir")

      dirty = Shell.capture!("git", "-C", tap_dir, "status", "--porcelain").strip
      Core.die("tap checkout #{tap_dir} has uncommitted or staged changes") unless dirty.empty?

      Core.section("Publishing Homebrew formula")
      Core.note("Version: #{version_str}")
      Core.note("Tap checkout: #{tap_dir}")

      rendered = render(
        version: version_str,
        manifest_path: manifest_path,
        url_base: url_base,
        repo_root: repo_root,
        template_path: template_path
      )

      empty_tap = !git_succeeds?(tap_dir, "rev-parse", "--verify", "HEAD")
      formula_path = File.join(tap_dir, FORMULA_REL_PATH)
      existing_content = File.file?(formula_path) ? File.read(formula_path, encoding: "utf-8") : nil

      if existing_content
        existing_version = extract_formula_version(existing_content)
        Core.die("could not determine existing version from #{FORMULA_REL_PATH}") if existing_version.nil?
        if Gem::Version.new(version_str) < Gem::Version.new(existing_version)
          Core.die("refusing to downgrade Homebrew formula from #{existing_version} to #{version_str}")
        end
      end

      if !empty_tap && existing_content == rendered
        if !dry_run && push
          remote_sha = origin_main_sha(tap_dir)
          head_sha = Shell.capture!("git", "-C", tap_dir, "rev-parse", "HEAD").strip
          if remote_sha != head_sha
            verify_pending_publisher_commit!(tap_dir, head_sha: head_sha, remote_sha: remote_sha)
            Shell.capture!("git", "-C", tap_dir, "push", "origin", "HEAD:refs/heads/main")
            Core.success("pushed pending Homebrew tap commit for #{version_str}")
            return { status: :pushed, formula_path: formula_path, version: version_str }
          end
        end

        Core.skipped("Formula/runewarp.rb is already up to date for #{version_str}")
        return { status: :unchanged, formula_path: formula_path, version: version_str }
      end

      if dry_run
        Core.note(empty_tap ? "Dry run: would bootstrap empty tap on main with #{FORMULA_REL_PATH} and README.md" : "Dry run: would update #{FORMULA_REL_PATH} for #{version_str}")
        report_diff(existing_content, rendered)
        Core.success("dry run completed for #{version_str}")
        return { status: :dry_run, formula_path: formula_path, version: version_str, empty_tap: empty_tap }
      end

      files_to_stage = [FORMULA_REL_PATH]
      if empty_tap
        Shell.capture!("git", "-C", tap_dir, "checkout", "-B", "main")
        readme_path = File.join(tap_dir, "README.md")
        unless File.file?(readme_path)
          File.write(readme_path, TAP_README, encoding: "utf-8")
          files_to_stage << "README.md"
        end
      end

      FileUtils.mkdir_p(File.dirname(formula_path))
      File.write(formula_path, rendered, encoding: "utf-8")
      Shell.capture!("git", "-C", tap_dir, "add", "--", *files_to_stage)

      commit_message = empty_tap ? "Bootstrap Homebrew tap with runewarp #{version_str}" : "Update runewarp to #{version_str}"
      commit_env = {
        "GIT_AUTHOR_NAME" => COMMIT_AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL" => COMMIT_AUTHOR_EMAIL,
        "GIT_COMMITTER_NAME" => COMMIT_AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL" => COMMIT_AUTHOR_EMAIL
      }
      Shell.capture!("git", "-C", tap_dir, "commit", "-m", commit_message, env: commit_env)
      Shell.capture!("git", "-C", tap_dir, "push", "origin", "HEAD:refs/heads/main") if push

      status = empty_tap ? :bootstrapped : :updated
      Core.success("#{empty_tap ? 'bootstrapped' : 'updated'} Homebrew tap for #{version_str}")
      { status: status, formula_path: formula_path, version: version_str }
    end

    def git_succeeds?(repo_dir, *args)
      _out, _err, status = Open3.capture3("git", "-C", repo_dir, *args)
      status.success?
    end

    def origin_main_sha(repo_dir)
      remote_line = Shell.capture!("git", "-C", repo_dir, "ls-remote", "origin", "refs/heads/main").strip
      return nil if remote_line.empty?

      remote_line.split(/\s+/, 2).first
    end

    def verify_pending_publisher_commit!(repo_dir, head_sha:, remote_sha:)
      parents = Shell.capture!("git", "-C", repo_dir, "rev-list", "--parents", "-n", "1", head_sha).strip.split[1..]
      expected_parents = remote_sha.nil? ? [] : [remote_sha]
      unless parents == expected_parents
        Core.die("refusing to push diverged or multi-commit local HEAD #{head_sha} against origin/main #{remote_sha || '(absent)'}")
      end

      author = Shell.capture!("git", "-C", repo_dir, "log", "-1", "--format=%an <%ae>", head_sha).strip
      expected_author = "#{COMMIT_AUTHOR_NAME} <#{COMMIT_AUTHOR_EMAIL}>"
      Core.die("refusing to push local commit #{head_sha} authored by #{author}") unless author == expected_author

      changed_files = Shell.capture!("git", "-C", repo_dir, "diff-tree", "--no-commit-id", "--name-only", "-r", "--root", head_sha).lines.map(&:strip).reject(&:empty?)
      allowed_files = remote_sha.nil? ? [FORMULA_REL_PATH, "README.md"] : [FORMULA_REL_PATH]
      unexpected = changed_files - allowed_files
      unless changed_files.include?(FORMULA_REL_PATH) && unexpected.empty?
        Core.die("refusing to push local commit #{head_sha} touching unexpected files: #{changed_files.join(', ')}")
      end
    end

    def report_diff(existing_content, rendered)
      Core.with_temp_dir("homebrew-diff") do |dir|
        old_path = File.join(dir, "old.rb")
        new_path = File.join(dir, "new.rb")
        File.write(old_path, existing_content.to_s, encoding: "utf-8")
        File.write(new_path, rendered, encoding: "utf-8")
        diff_out, _err, _status = Open3.capture3("diff", "-u", "--label", "a/#{FORMULA_REL_PATH}", "--label", "b/#{FORMULA_REL_PATH}", old_path, new_path)
        $stderr.write(diff_out) unless diff_out.empty?
      end
    end
  end
end
