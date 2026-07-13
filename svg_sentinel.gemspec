# frozen_string_literal: true

require_relative "lib/svg_sentinel/version"

Gem::Specification.new do |spec|
  spec.name = "svg_sentinel"
  spec.version = SvgSentinel::VERSION
  spec.authors = ["Suleyman Musayev"]
  spec.email = ["slmusayev@gmail.com"]

  spec.summary = "Lint or sanitize untrusted SVG for scripts, external references, and other unsafe content"
  spec.description = "A small, dependency-light Ruby tool for untrusted SVG. It flags the things " \
                     "that make SVG dangerous to render or embed: scripts, event handlers, " \
                     "javascript: URIs, external references (including inside CSS), scriptable " \
                     "data: URIs, foreign objects, XXE via DOCTYPE or ENTITY declarations, and " \
                     "nested-<use> render bombs. It can also sanitize - rewrite an SVG into a safe " \
                     "one - and re-rates findings for the rendering context (inline vs <img>). " \
                     "Normalises encoding, caps size, and bounds structural shape on a streaming " \
                     "pass so it is safe to point at hostile input. Ships a strict allowlist " \
                     "profile for brand-mark logos (BIMI-style), a general profile, YAML config, " \
                     "and a CLI with CI-friendly exit codes and SARIF output. Pure Ruby, parses " \
                     "with REXML, no native extensions."
  spec.homepage = "https://github.com/msuliq/svg_sentinel"
  spec.license = "MIT"

  spec.required_ruby_version = ">= 3.1.0"

  spec.metadata = {
    "rubygems_mfa_required" => "true",
    "homepage_uri" => spec.homepage,
    "source_code_uri" => "https://github.com/msuliq/svg_sentinel",
    "changelog_uri" => "https://github.com/msuliq/svg_sentinel/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "https://github.com/msuliq/svg_sentinel/issues"
  }

  spec.files = Dir.chdir(__dir__) do
    Dir["{lib,exe}/**/*", "LICENSE", "README.md", "CHANGELOG.md"]
  end

  spec.bindir = "exe"
  spec.executables = ["svg_sentinel"]
  spec.require_paths = ["lib"]

  # One lean, pure-Ruby dependency. REXML is a maintained standard-library gem
  # with no native build, declared explicitly for Ruby versions that no longer
  # bundle it by default.
  spec.add_dependency "rexml", "~> 3.2"
end
