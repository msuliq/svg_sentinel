# frozen_string_literal: true

require "optparse"
require "json"
require_relative "../svg_sentinel"
require_relative "config"
require_relative "sarif"

module SvgSentinel
  # Command-line entry point. Scans one or more SVG files (or STDIN) and exits
  # non-zero when any input is unsafe, so it drops into CI and pre-commit hooks.
  #
  #   svg_sentinel logo.svg                 # exit 0 if safe, 1 if unsafe
  #   cat logo.svg | svg_sentinel           # read from STDIN
  #   svg_sentinel --format sarif *.svg     # SARIF for code scanning
  #   svg_sentinel --context img icons/*.svg
  #
  # Settings come from `.svg_sentinel.yml` (auto-discovered in the working
  # directory, or --config PATH); command-line flags override the file.
  #
  # Exit codes:
  #   0  every input scanned and safe
  #   1  at least one input scanned as unsafe (takes precedence, so CI fails)
  #   2  a usage/config error, or an input could not be read
  class CLI
    EXIT_SAFE = 0
    EXIT_UNSAFE = 1
    EXIT_ERROR = 2

    # Options that Sanitizer accepts (context/overrides are scan-only).
    SANITIZE_KEYS = %i[
      profile allow_external allow_data_uri
      max_bytes hard_max_bytes max_depth max_nodes max_attributes
    ].freeze

    def self.run(argv, stdin: $stdin, stdout: $stdout, stderr: $stderr)
      new(stdin: stdin, stdout: stdout, stderr: stderr).run(argv)
    end

    def initialize(stdin: $stdin, stdout: $stdout, stderr: $stderr)
      @stdin = stdin
      @stdout = stdout
      @stderr = stderr
      @done = false
    end

    def run(argv)
      flags = {}
      meta = {format: :text, config: nil, sanitize: false}
      paths = parse!(argv, flags, meta)
      return EXIT_SAFE if @done # --help / --version already printed

      scan_opts = load_config(meta[:config]).to_scan_options.merge(flags)
      inputs = collect_inputs(paths)

      return run_sanitize(inputs, scan_opts) if meta[:sanitize]

      run_scan(inputs, scan_opts, meta[:format])
    rescue OptionParser::ParseError, ConfigError => e
      @stderr.puts("svg_sentinel: #{e.message}")
      EXIT_ERROR
    end

    private

    def run_scan(inputs, scan_opts, format)
      results = []
      had_error = false

      inputs.each do |label, source|
        if source.nil?
          had_error = true
          next
        end
        results << [label, SvgSentinel.scan(source, **scan_opts)]
      end

      emit(results, format)

      return EXIT_UNSAFE if results.any? { |_, r| !r.safe? }
      return EXIT_ERROR if had_error

      EXIT_SAFE
    end

    # Writes cleaned SVG to stdout for each input; an input that cannot be made
    # safe is rejected (stderr note) and makes the run exit non-zero.
    def run_sanitize(inputs, scan_opts)
      san_opts = scan_opts.slice(*SANITIZE_KEYS)
      had_error = false
      rejected = false

      inputs.each do |label, source|
        if source.nil?
          had_error = true
          next
        end
        clean = SvgSentinel.sanitize(source, **san_opts)
        if clean
          @stdout.puts(clean)
        else
          @stderr.puts("svg_sentinel: #{label}: cannot be sanitized safely; rejected")
          rejected = true
        end
      end

      return EXIT_UNSAFE if rejected
      return EXIT_ERROR if had_error

      EXIT_SAFE
    end

    def parse!(argv, flags, meta)
      parser = OptionParser.new do |o|
        o.banner = "Usage: svg_sentinel [options] [file ...]"
        o.separator("")
        o.separator("Reads SVG files (or STDIN when no files are given, or for '-').")
        o.separator("")
        o.on("--profile PROFILE", %w[strict general], "Profile: strict (default) or general") do |v|
          flags[:profile] = v.to_sym
        end
        o.on("--context CONTEXT", %w[inline standalone img css_background],
          "Rendering context (default inline)") { |v| flags[:context] = v.to_sym }
        o.on("--[no-]allow-external", "Permit http(s)/ftp references") { |v| flags[:allow_external] = v }
        o.on("--[no-]allow-data-uri", "Permit non-scriptable data: URIs") { |v| flags[:allow_data_uri] = v }
        o.on("--max-bytes N", Integer, "Soft size-warning threshold (0 disables)") do |v|
          flags[:max_bytes] = v
        end
        o.on("--hard-max-bytes N", Integer, "Hard cap; refuse to parse above it (0 disables)") do |v|
          flags[:hard_max_bytes] = v
        end
        o.on("--max-depth N", Integer, "Max element nesting depth (0 disables)") { |v| flags[:max_depth] = v }
        o.on("--max-nodes N", Integer, "Max element count (0 disables)") { |v| flags[:max_nodes] = v }
        o.on("--max-attributes N", Integer, "Max attributes on one element (0 disables)") do |v|
          flags[:max_attributes] = v
        end
        o.on("--format FORMAT", %w[text json sarif], "Output format (default text)") do |v|
          meta[:format] = v.to_sym
        end
        o.on("--json", "Alias for --format json") { meta[:format] = :json }
        o.on("--config PATH", "Load settings from PATH (default .svg_sentinel.yml)") do |v|
          meta[:config] = v
        end
        o.on("--sanitize", "Write cleaned SVG to stdout instead of scanning") { meta[:sanitize] = true }
        o.on("-h", "--help", "Show this help") do
          @stdout.puts(o)
          @done = true
        end
        o.on("-v", "--version", "Show version") do
          @stdout.puts(SvgSentinel::VERSION)
          @done = true
        end
      end
      parser.parse(argv)
    end

    def load_config(path)
      return Config.load_file(path) if path

      Config.discover(Dir.pwd)
    rescue SystemCallError => e
      raise ConfigError, "config: #{e.message}"
    end

    def collect_inputs(paths)
      return [["(stdin)", read_stdin]] if paths.empty?

      paths.map do |path|
        (path == "-") ? ["(stdin)", read_stdin] : [path, read_file(path)]
      end
    end

    def read_stdin
      @stdin.binmode if @stdin.respond_to?(:binmode)
      @stdin.read
    end

    def read_file(path)
      File.binread(path)
    rescue SystemCallError => e
      @stderr.puts("svg_sentinel: #{path}: #{e.message}")
      nil
    end

    def emit(results, format)
      case format
      when :json then emit_json(results)
      when :sarif then emit_sarif(results)
      else emit_text(results)
      end
    end

    def emit_text(results)
      results.each do |label, result|
        status = result.safe? ? "SAFE" : "UNSAFE"
        @stdout.puts("#{label}: #{status} (#{result.criticals.size} critical, #{result.warnings.size} warning)")
        result.findings.each do |f|
          location = (f.path && !f.path.empty?) ? "  (#{f.path})" : ""
          detail = f.detail ? " - #{f.detail}" : ""
          @stdout.puts("  [#{f.severity}/#{f.category}] #{f.code}: #{f.message}#{detail}#{location}")
        end
      end
    end

    def emit_json(results)
      payload = results.map { |label, result| {file: label}.merge(result.to_h) }
      @stdout.puts(JSON.pretty_generate(payload))
    end

    def emit_sarif(results)
      @stdout.puts(JSON.pretty_generate(Sarif.document(results)))
    end
  end
end
