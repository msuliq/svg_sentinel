# frozen_string_literal: true

require "svg_sentinel/sarif"

RSpec.describe SvgSentinel::Sarif do
  def scan(svg, **opts)
    SvgSentinel.scan(svg, **opts)
  end

  it "builds a SARIF 2.1.0 log with tool, rules, and results" do
    result = scan(%(<svg xmlns="http://www.w3.org/2000/svg"><g><script/></g></svg>))
    doc = described_class.document([["logo.svg", result]])

    expect(doc["version"]).to eq("2.1.0")
    run = doc["runs"].first
    expect(run["tool"]["driver"]["name"]).to eq("svg_sentinel")
    expect(run["tool"]["driver"]["rules"].map { |r| r["id"] }).to include("script_element")

    finding = run["results"].find { |r| r["ruleId"] == "script_element" }
    expect(finding["level"]).to eq("error")
    expect(finding["locations"].first["physicalLocation"]["artifactLocation"]["uri"]).to eq("logo.svg")
    expect(finding["locations"].first["logicalLocations"].first["fullyQualifiedName"]).to eq("svg/g/script")
  end

  it "maps severity to SARIF level" do
    result = scan(%(<svg xmlns="http://www.w3.org/2000/svg"><image href="https://x/y.png"/></svg>), profile: :general)
    doc = described_class.document([["logo.svg", result]])
    external = doc["runs"].first["results"].find { |r| r["ruleId"] == "external_ref" }
    expect(external["level"]).to eq("warning")
  end

  it "deduplicates rules across results" do
    result = scan(%(<svg xmlns="http://www.w3.org/2000/svg"><script/><script/></svg>))
    doc = described_class.document([["logo.svg", result]])
    rule_ids = doc["runs"].first["tool"]["driver"]["rules"].map { |r| r["id"] }
    expect(rule_ids.count("script_element")).to eq(1)
  end
end
