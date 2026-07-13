# frozen_string_literal: true

require "svg_sentinel/cli"
require "stringio"
require "json"
require "tmpdir"

RSpec.describe SvgSentinel::CLI do
  def run(argv, stdin: "")
    out = StringIO.new
    err = StringIO.new
    code = described_class.run(argv, stdin: StringIO.new(stdin), stdout: out, stderr: err)
    [code, out.string, err.string]
  end

  def with_svg(contents)
    Dir.mktmpdir do |dir|
      path = File.join(dir, "in.svg")
      File.binwrite(path, contents)
      yield path
    end
  end

  it "exits 0 and reports SAFE for a clean logo" do
    with_svg(%(<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>)) do |path|
      code, out, = run([path])
      expect(code).to eq(0)
      expect(out).to include("SAFE")
    end
  end

  it "exits 1 and reports UNSAFE for a scripted SVG" do
    with_svg(%(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>)) do |path|
      code, out, = run([path])
      expect(code).to eq(1)
      expect(out).to include("UNSAFE")
      expect(out).to include("script_element")
    end
  end

  it "reads from STDIN when given no files" do
    code, out, = run([], stdin: %(<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>))
    expect(code).to eq(1)
    expect(out).to include("(stdin)")
  end

  it "emits JSON with --json" do
    with_svg(%(<svg xmlns="http://www.w3.org/2000/svg"><script/></svg>)) do |path|
      code, out, = run(["--json", path])
      expect(code).to eq(1)
      parsed = JSON.parse(out)
      expect(parsed.first["safe"]).to be(false)
      expect(parsed.first["findings"].map { |f| f["code"] }).to include("script_element")
    end
  end

  it "honours --profile general" do
    with_svg(%(<svg xmlns="http://www.w3.org/2000/svg"><animate attributeName="x"/></svg>)) do |path|
      _, strict_out, = run([path])
      _, general_out, = run(["--profile", "general", path])
      expect(strict_out).to include("animation")
      expect(general_out).not_to include("animation")
    end
  end

  it "exits 2 for an unreadable file" do
    code, _, err = run(["/no/such/file.svg"])
    expect(code).to eq(2)
    expect(err).to include("svg_sentinel")
  end

  it "exits 2 on a bad option value" do
    code, = run(["--profile", "bogus"])
    expect(code).to eq(2)
  end

  it "prints the version and exits 0" do
    code, out, = run(["--version"])
    expect(code).to eq(0)
    expect(out.strip).to eq(SvgSentinel::VERSION)
  end

  it "prints help and exits 0" do
    code, out, = run(["--help"])
    expect(code).to eq(0)
    expect(out).to include("Usage: svg_sentinel")
  end

  describe "--sanitize" do
    it "writes cleaned SVG to stdout and exits 0" do
      dirty = %(<svg xmlns="http://www.w3.org/2000/svg"><script>x()</script><rect width="1" height="1"/></svg>)
      code, out, = run(["--sanitize"], stdin: dirty)
      expect(code).to eq(0)
      expect(out).not_to include("script")
      expect(out).to include("rect")
    end

    it "rejects unsanitizable input with exit 1" do
      code, out, err = run(["--sanitize"], stdin: %(<!DOCTYPE svg><svg xmlns="http://www.w3.org/2000/svg"/>))
      expect(code).to eq(1)
      expect(out.strip).to be_empty
      expect(err).to include("cannot be sanitized safely")
    end
  end
end
