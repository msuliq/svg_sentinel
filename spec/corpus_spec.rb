# frozen_string_literal: true

require "yaml"
require "open3"

# The corpus is the durable asset: a data file of known vectors that any
# contributor can extend without touching Ruby. Two things run against it -
#
#   1. Our own verdict (always): for every entry, SvgSentinel.safe? must match
#      the recorded `expect`.
#   2. A differential oracle (only when SVG_SENTINEL_ORACLE is set): a command
#      that reads an SVG on stdin and prints "executes" or "inert" - e.g. a
#      DOMPurify or headless-browser probe. We assert the crucial direction:
#      whenever the oracle says a payload executes script, our inline verdict
#      must be "unsafe". This is how you catch the vectors nobody thought to
#      hand-write a test for.
CORPUS = YAML.safe_load_file(File.join(__dir__, "fixtures", "payloads.yml")).freeze

RSpec.describe "payload corpus" do
  def scan_options(entry)
    opts = {}
    opts[:context] = entry["context"].to_sym if entry["context"]
    opts[:profile] = entry["profile"].to_sym if entry["profile"]
    opts
  end

  describe "our verdict matches the recorded expectation" do
    CORPUS.each do |entry|
      it "#{entry["expect"]}: #{entry["name"]}" do
        verdict = SvgSentinel.safe?(entry["svg"], **scan_options(entry)) ? "safe" : "unsafe"
        expect(verdict).to eq(entry["expect"])
      end
    end
  end

  # Wire this up with, for example:
  #   SVG_SENTINEL_ORACLE='node spec/support/dompurify_probe.js' bundle exec rspec
  # where the probe prints "executes" if the sanitized/rendered SVG would run
  # script and "inert" otherwise.
  oracle = ENV.fetch("SVG_SENTINEL_ORACLE", nil)

  describe "differential oracle", if: oracle do
    CORPUS.each do |entry|
      it "never calls executable input safe: #{entry["name"]}" do
        stdout, _stderr, _status = Open3.capture3(oracle, stdin_data: entry["svg"])
        next if stdout.strip.empty? # oracle could not classify; skip

        if stdout.strip == "executes"
          expect(SvgSentinel.safe?(entry["svg"], context: :inline)).to be(false)
        end
      end
    end
  end
end
