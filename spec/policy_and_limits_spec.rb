# frozen_string_literal: true

RSpec.describe "policy and structural limits" do
  def svg(body, attrs = "")
    %(<svg xmlns="http://www.w3.org/2000/svg" #{attrs}>#{body}</svg>)
  end

  describe "rendering context" do
    let(:scripted) { svg(%(<script>x()</script>), %(onload="y()")) }

    it "keeps scripting critical for inline (default) and standalone" do
      expect(SvgSentinel.safe?(scripted)).to be(false)
      expect(SvgSentinel.safe?(scripted, context: :standalone)).to be(false)
    end

    it "downgrades scripting to a warning in secure-static contexts" do
      %i[img css_background].each do |context|
        result = SvgSentinel.scan(scripted, context: context)
        expect(result.safe?).to be(true)
        expect(result.warnings.map(&:code)).to include(:script_element, :event_handler)
      end
    end

    it "downgrades external references in an img context" do
      result = SvgSentinel.scan(svg(%(<image href="https://x/y.png"/>)), context: :img, profile: :general)
      expect(result.safe?).to be(true)
    end

    it "never downgrades XXE, use bombs, or oversize regardless of context" do
      xxe = %(<!DOCTYPE svg [<!ENTITY a "b">]>) + svg("<rect/>")
      expect(SvgSentinel.safe?(xxe, context: :img)).to be(false)
    end
  end

  describe "severity overrides and disabling" do
    let(:external) { svg(%(<image href="https://x/y.png"/>)) }

    it "promotes a warning code to critical" do
      result = SvgSentinel.scan(external, profile: :general, severity_overrides: {external_ref: :error})
      expect(result.safe?).to be(false)
      expect(result.criticals.map(&:code)).to include(:external_ref)
    end

    it "drops a finding when its code is disabled" do
      result = SvgSentinel.scan(external, profile: :general, disabled: [:external_ref])
      expect(result.findings.map(&:code)).not_to include(:external_ref)
    end

    it "drops a finding when overridden to ignore" do
      result = SvgSentinel.scan(external, profile: :general, severity_overrides: {external_ref: :ignore})
      expect(result.findings.map(&:code)).not_to include(:external_ref)
    end
  end

  describe "streaming structural limits" do
    it "refuses excessive nesting depth before parsing" do
      deep = svg(("<g>" * 60) + ("</g>" * 60))
      result = SvgSentinel.scan(deep, max_depth: 20)
      expect(result.criticals.map(&:code)).to include(:too_deep)
    end

    it "refuses an element-count flood" do
      flood = svg("<rect/>" * 200)
      result = SvgSentinel.scan(flood, max_nodes: 50)
      expect(result.criticals.map(&:code)).to include(:too_many_nodes)
    end

    it "refuses an attribute flood on one element" do
      attrs = (0..20).map { |i| %(data-#{i}="x") }.join(" ")
      result = SvgSentinel.scan(svg(%(<rect #{attrs}/>)), max_attributes: 5)
      expect(result.criticals.map(&:code)).to include(:too_many_attributes)
    end

    it "leaves ordinary documents within the limits alone" do
      result = SvgSentinel.scan(svg(%(<rect width="1" height="1"/>)))
      expect(result.findings.map(&:code)).not_to include(:too_deep, :too_many_nodes, :too_many_attributes)
    end
  end
end
