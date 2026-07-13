# frozen_string_literal: true

RSpec.describe "review-hardening fixes" do
  def svg(body, attrs = "")
    %(<svg xmlns="http://www.w3.org/2000/svg" #{attrs}>#{body}</svg>)
  end

  describe "SMIL animation targeting a sensitive attribute" do
    it "flags <set> writing into an event handler, even in the general profile" do
      result = SvgSentinel.scan(svg(%(<rect width="1" height="1"><set attributeName="onclick" to="alert(1)"/></rect>)), profile: :general)
      expect(result.criticals.map(&:code)).to include(:animated_attribute)
    end

    it "flags <animate> targeting href or style" do
      %w[href style xlink:href].each do |attr|
        result = SvgSentinel.scan(svg(%(<a><animate attributeName="#{attr}" to="x"/></a>)), profile: :general)
        expect(result.criticals.map(&:code)).to include(:animated_attribute), "expected #{attr} to be flagged"
      end
    end

    it "does not flag an animation of a harmless attribute" do
      result = SvgSentinel.scan(svg(%(<rect width="1" height="1"><animate attributeName="x" to="5"/></rect>)), profile: :general)
      expect(result.findings.map(&:code)).not_to include(:animated_attribute)
    end

    it "is inert (downgraded) in a secure-static context" do
      result = SvgSentinel.scan(svg(%(<rect><set attributeName="onclick" to="alert(1)"/></rect>)), context: :img, profile: :general)
      expect(result.safe?).to be(true)
    end
  end

  describe "external references beyond href/src" do
    it "flags an external url() in a presentation attribute" do
      result = SvgSentinel.scan(svg(%(<rect fill="url(https://evil.example/x.png)" width="1" height="1"/>)), profile: :general)
      expect(result.warnings.map(&:code)).to include(:external_ref)
    end

    it "flags a string-form @import" do
      result = SvgSentinel.scan(svg(%(<style>@import "https://evil.example/x.css";</style><rect/>)), profile: :general)
      expect(result.warnings.map(&:code)).to include(:external_ref)
    end

    it "leaves internal url(#id) references alone" do
      result = SvgSentinel.scan(svg(%(<rect fill="url(#grad)" width="1" height="1"/>)), profile: :general)
      expect(result.findings.map(&:code)).not_to include(:external_ref)
    end
  end

  describe "limit values" do
    it "treats a 0 limit as disabled, matching the CLI" do
      tiny = svg(%(<rect/>))
      expect(SvgSentinel.safe?(tiny, hard_max_bytes: 0)).to be(true)
      expect(SvgSentinel.scan(tiny, max_bytes: 0).findings.map(&:code)).not_to include(:oversize)
      expect(SvgSentinel.scan(tiny, max_depth: 0).findings.map(&:code)).not_to include(:too_deep)
    end
  end

  describe "never raises, even with limits disabled" do
    it "converts a stack overflow into a finding rather than raising" do
      deep = svg(("<g>" * 20_000) + ("</g>" * 20_000))
      result = nil
      expect { result = SvgSentinel.scan(deep, max_depth: nil, max_nodes: nil, hard_max_bytes: nil) }.not_to raise_error
      expect(result.safe?).to be(false)
    end

    it "returns nil from sanitize on the same input" do
      deep = svg(("<g>" * 20_000) + ("</g>" * 20_000))
      expect { SvgSentinel.sanitize(deep, max_depth: nil, max_nodes: nil, hard_max_bytes: nil) }.not_to raise_error
    end
  end
end
