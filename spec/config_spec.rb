# frozen_string_literal: true

require "svg_sentinel/config"
require "tmpdir"

RSpec.describe SvgSentinel::Config do
  describe "#to_scan_options" do
    it "maps profile and context to symbols and passes options through" do
      config = described_class.new(
        "profile" => "general", "context" => "img",
        "allow_external" => true, "max_bytes" => 1000
      )
      opts = config.to_scan_options
      expect(opts).to include(profile: :general, context: :img, allow_external: true, max_bytes: 1000)
    end

    it "carries severity overrides and disabled codes" do
      config = described_class.new("severity" => {"external_ref" => "error"}, "disabled" => ["css_import"])
      opts = config.to_scan_options
      expect(opts[:severity_overrides]).to eq(external_ref: "error")
      expect(opts[:disabled]).to eq([:css_import])
    end

    it "omits keys that were not set" do
      expect(described_class.new({}).to_scan_options).to eq({})
    end
  end

  describe ".load_file and .discover" do
    it "loads settings from a YAML file" do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "cfg.yml")
        File.write(path, "profile: general\n")
        expect(described_class.load_file(path).to_scan_options).to eq(profile: :general)
      end
    end

    it "discovers .svg_sentinel.yml in a directory" do
      Dir.mktmpdir do |dir|
        File.write(File.join(dir, ".svg_sentinel.yml"), "context: img\n")
        expect(described_class.discover(dir).to_scan_options).to eq(context: :img)
      end
    end

    it "returns empty options when no file is present" do
      Dir.mktmpdir do |dir|
        expect(described_class.discover(dir).to_scan_options).to eq({})
      end
    end

    it "rejects a config that is not a mapping" do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "bad.yml")
        File.write(path, "- just\n- a\n- list\n")
        expect { described_class.load_file(path) }.to raise_error(SvgSentinel::ConfigError)
      end
    end

    it "raises ConfigError (not a raw Psych error) on invalid YAML" do
      Dir.mktmpdir do |dir|
        path = File.join(dir, "broken.yml")
        File.write(path, "profile: [unclosed\n  bad: yaml\n")
        expect { described_class.load_file(path) }.to raise_error(SvgSentinel::ConfigError)
      end
    end
  end

  describe "integration with the scanner" do
    it "applies a loaded config through scan options" do
      config = described_class.new("profile" => "general", "severity" => {"external_ref" => "error"})
      svg = %(<svg xmlns="http://www.w3.org/2000/svg"><image href="https://x/y.png"/></svg>)
      result = SvgSentinel.scan(svg, **config.to_scan_options)
      expect(result.criticals.map(&:code)).to include(:external_ref)
    end
  end
end
