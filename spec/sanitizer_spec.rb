# frozen_string_literal: true

RSpec.describe SvgSentinel do
  def svg(body, attrs = "")
    %(<svg xmlns="http://www.w3.org/2000/svg" #{attrs}>#{body}</svg>)
  end

  describe ".sanitize" do
    it "removes scripts, handlers, and dangerous URIs, leaving safe output" do
      dirty = svg(%(<script>alert(1)</script><rect width="1" height="1" onclick="x()"/><a href="javascript:alert(1)"><text>hi</text></a>), %(onload="evil()"))
      clean = described_class.sanitize(dirty, profile: :general)
      expect(clean).not_to include("script")
      expect(clean).not_to include("onload")
      expect(clean).not_to include("onclick")
      expect(clean).not_to include("javascript")
      expect(described_class.safe?(clean)).to be(true)
    end

    it "drops a dangerous <style> element wholesale" do
      clean = described_class.sanitize(svg(%(<style>rect{fill:url(javascript:alert(1))}</style><rect/>)), profile: :general)
      expect(clean).not_to include("style")
      expect(described_class.safe?(clean)).to be(true)
    end

    it "strips animation and non-allowlisted elements in the strict profile" do
      clean = described_class.sanitize(svg(%(<rect width="1" height="1"><animate attributeName="x"/></rect><blink>x</blink>)))
      expect(clean).not_to include("animate")
      expect(clean).not_to include("blink")
      expect(clean).to include("rect")
    end

    it "keeps external references when opted in" do
      clean = described_class.sanitize(svg(%(<image href="https://example.com/logo.png"/>)), profile: :general, allow_external: true)
      expect(clean).to include("https://example.com/logo.png")
    end

    it "strips external references by default" do
      clean = described_class.sanitize(svg(%(<image href="https://example.com/logo.png"/>)), profile: :general)
      expect(clean).not_to include("https://example.com")
    end

    it "returns nil for structurally unsanitizable input" do
      expect(described_class.sanitize(%(<!DOCTYPE svg><svg xmlns="http://www.w3.org/2000/svg"/>))).to be_nil
      expect(described_class.sanitize("<svg><rect></svg>")).to be_nil
      expect(described_class.sanitize("<html><body>x</body></html>")).to be_nil
      expect(described_class.sanitize("")).to be_nil
      expect(described_class.sanitize(nil)).to be_nil
    end

    it "preserves a clean logo" do
      clean = described_class.sanitize(svg(%(<rect width="10" height="10" fill="#0af"/>)))
      expect(described_class.scan(clean).findings).to be_empty
    end

    it "removes a SMIL animation that targets an event handler (general profile)" do
      clean = described_class.sanitize(svg(%(<rect width="1" height="1"><set attributeName="onclick" to="alert(1)"/></rect>)), profile: :general)
      expect(clean).not_to include("onclick")
      expect(described_class.safe?(clean)).to be(true)
    end

    it "strips an external url() from a presentation attribute" do
      clean = described_class.sanitize(svg(%(<rect fill="url(https://evil.example/x.png)" width="1" height="1"/>)), profile: :general)
      expect(clean).not_to include("evil.example")
    end

    it "strips a string-form @import by dropping the <style>" do
      clean = described_class.sanitize(svg(%(<style>@import "https://evil.example/x.css";</style><rect/>)), profile: :general)
      expect(clean).not_to include("@import")
      expect(described_class.safe?(clean)).to be(true)
    end
  end
end
