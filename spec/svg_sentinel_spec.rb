# frozen_string_literal: true

RSpec.describe SvgSentinel do
  def svg(body, attrs = "")
    %(<svg xmlns="http://www.w3.org/2000/svg" #{attrs}>#{body}</svg>)
  end

  describe "safe SVG" do
    it "passes a plain logo" do
      result = described_class.scan(svg(%(<rect width="10" height="10" fill="#0af"/>)))
      expect(result.safe?).to be(true)
      expect(result.findings).to be_empty
    end

    it "allows gradients and titles" do
      body = %(<title>Logo</title><defs><linearGradient id="g"/></defs><path d="M0 0h10v10H0z" fill="url(#g)"/>)
      expect(described_class.safe?(svg(body))).to be(true)
    end

    it "allows internal fragment references" do
      expect(described_class.safe?(svg(%(<use href="#shape"/>)))).to be(true)
    end
  end

  describe "critical findings" do
    it "flags a <script> element" do
      result = described_class.scan(svg(%(<script>alert(1)</script>)))
      expect(result.safe?).to be(false)
      expect(result.criticals.map(&:code)).to include(:script_element)
    end

    it "flags event-handler attributes" do
      result = described_class.scan(svg(%(<rect onload="alert(1)" width="1" height="1"/>)))
      expect(result.criticals.map(&:code)).to include(:event_handler)
    end

    it "flags javascript: URIs, including obfuscated ones" do
      expect(described_class.safe?(svg(%(<a href="javascript:alert(1)">x</a>)))).to be(false)
      obfuscated = svg(%(<a href="java\tscript:alert(1)">x</a>))
      expect(described_class.safe?(obfuscated)).to be(false)
    end

    it "flags data: URIs by default" do
      result = described_class.scan(svg(%(<image href="data:image/svg+xml;base64,PHN2Zz4="/>)))
      expect(result.criticals.map(&:code)).to include(:data_uri)
    end

    it "flags foreign objects" do
      result = described_class.scan(svg(%(<foreignObject><body>hi</body></foreignObject>)))
      expect(result.criticals.map(&:code)).to include(:foreign_element)
    end

    it "refuses a DOCTYPE (XXE / billion laughs)" do
      payload = %(<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY x "y">]>) + svg("<rect/>")
      result = described_class.scan(payload)
      expect(result.safe?).to be(false)
      expect(result.criticals.map(&:code)).to include(:doctype)
    end

    it "flags expression() in CSS" do
      result = described_class.scan(svg(%(<rect style="width:expression(alert(1))" height="1"/>)))
      expect(result.criticals.map(&:code)).to include(:css_script)
    end

    it "treats empty input as unsafe" do
      expect(described_class.safe?("")).to be(false)
      expect(described_class.safe?(nil)).to be(false)
    end

    it "treats unparseable input as unsafe" do
      expect(described_class.safe?("<svg><rect></svg>")).to be(false)
    end
  end

  describe "warnings (allowed in general, blocked by strict profile)" do
    it "warns on external references but stays safe" do
      result = described_class.scan(svg(%(<image href="https://example.com/logo.png"/>)))
      expect(result.safe?).to be(true)
      codes = result.warnings.map(&:code)
      expect(codes).to include(:external_ref)
      expect(codes).to include(:raster_image)
    end

    it "warns on animation in strict profile" do
      result = described_class.scan(svg(%(<rect width="1" height="1"><animate attributeName="x"/></rect>)))
      expect(result.warnings.map(&:code)).to include(:animation)
      expect(result.safe?).to be(true)
    end

    it "does not warn on animation in general profile" do
      result = described_class.scan(svg(%(<rect width="1" height="1"><animate attributeName="x"/></rect>)), profile: :general)
      expect(result.warnings.map(&:code)).not_to include(:animation)
    end
  end

  describe "options" do
    it "allows external references when opted in" do
      result = described_class.scan(svg(%(<image href="https://example.com/logo.png"/>)), allow_external: true, profile: :general)
      expect(result.findings.map(&:code)).not_to include(:external_ref)
    end

    it "allows data URIs when opted in" do
      result = described_class.scan(svg(%(<image href="data:image/png;base64,AAAA"/>)), allow_data_uri: true, profile: :general)
      expect(result.findings.map(&:code)).not_to include(:data_uri)
    end

    it "warns on oversize input" do
      big = svg(%(<rect width="1" height="1"/>) + ("<!-- #{"x" * 100} -->" * 400))
      result = described_class.scan(big, max_bytes: 1000)
      expect(result.warnings.map(&:code)).to include(:oversize)
    end

    it "refuses to parse input past the hard cap" do
      big = svg("<rect/>" * 100)
      result = described_class.scan(big, hard_max_bytes: 100)
      expect(result.safe?).to be(false)
      expect(result.criticals.map(&:code)).to include(:too_large)
    end
  end

  describe "findings metadata" do
    it "tags security vs policy and records the element path" do
      result = described_class.scan(svg(%(<g><script>x()</script></g>)))
      script = result.findings.find { |f| f.code == :script_element }
      expect(script.category).to eq(:security)
      expect(script.path).to eq("svg/g/script")
    end

    it "separates security_findings from policy_findings" do
      result = described_class.scan(svg(%(<image href="https://example.com/logo.png"/><animate attributeName="x"/>)))
      expect(result.security_findings.map(&:code)).to include(:external_ref)
      expect(result.policy_findings.map(&:code)).to include(:raster_image, :animation)
    end
  end

  describe "hostile-input safety" do
    it "never raises on invalid-byte input" do
      expect { described_class.scan("\xFF\xFE<svg></svg>") }.not_to raise_error
      expect(described_class.safe?("\xFF\xFE<svg></svg>")).to be(false)
    end

    it "flags invalid UTF-8 as malformed rather than crashing" do
      result = described_class.scan("\xC3\x28<svg></svg>")
      expect(result.criticals.map(&:code)).to include(:malformed)
    end

    it "catches a DOCTYPE hidden in UTF-16 rather than letting it slip past" do
      utf16 = %(<!DOCTYPE svg [<!ENTITY x "y">]>) + svg("<rect/>")
      bom_utf16 = "﻿#{utf16}".encode("UTF-16LE")
      bytes = ["\xFF\xFE"].pack("a*") + bom_utf16.b
      result = described_class.scan(bytes)
      expect(result.safe?).to be(false)
      expect(result.criticals.map(&:code)).to include(:doctype)
    end

    it "never raises across a fuzz corpus of random bytes" do
      500.times do
        blob = Array.new(rand(0..64)) { rand(256).chr }.join
        expect { described_class.scan(blob) }.not_to raise_error
      end
    end
  end

  describe "DOCTYPE detection precision" do
    it "does not false-positive on a DOCTYPE mentioned in a comment" do
      result = described_class.scan(svg(%(<!-- e.g. <!DOCTYPE svg> --><rect/>)))
      expect(result.safe?).to be(true)
      expect(result.findings.map(&:code)).not_to include(:doctype)
    end
  end

  describe "CSS url() references" do
    it "flags an external url() inside a <style> element" do
      result = described_class.scan(svg(%(<style>rect{fill:url(https://evil.example/track.png)}</style><rect/>)), profile: :general)
      expect(result.warnings.map(&:code)).to include(:external_ref)
    end

    it "flags a javascript: url() inside a style attribute" do
      result = described_class.scan(svg(%(<rect style="fill:url(javascript:alert(1))"/>)))
      expect(result.criticals.map(&:code)).to include(:css_script)
    end

    it "sees through CSS-comment-split expression()" do
      result = described_class.scan(svg(%(<rect style="width:expr/* */ession(alert(1))"/>)))
      expect(result.criticals.map(&:code)).to include(:css_script)
    end
  end

  describe "data: URI media types" do
    it "still refuses a scriptable data: URI even when data URIs are allowed" do
      payload = svg(%(<image href="data:image/svg+xml;base64,PHN2Zz48c2NyaXB0Lz48L3N2Zz4="/>))
      result = described_class.scan(payload, allow_data_uri: true, profile: :general)
      expect(result.criticals.map(&:code)).to include(:data_uri)
    end

    it "allows a raster data: URI when opted in" do
      result = described_class.scan(svg(%(<image href="data:image/png;base64,AAAA"/>)), allow_data_uri: true, profile: :general)
      expect(result.findings.map(&:code)).not_to include(:data_uri)
    end
  end

  describe "strict allowlist" do
    it "flags an element outside the allowlist" do
      result = described_class.scan(svg(%(<blink>x</blink>)))
      expect(result.warnings.map(&:code)).to include(:disallowed_element)
      expect(result.safe?).to be(true)
    end

    it "does not apply the allowlist in the general profile" do
      result = described_class.scan(svg(%(<blink>x</blink>)), profile: :general)
      expect(result.findings.map(&:code)).not_to include(:disallowed_element)
    end

    it "leaves ordinary shape and structural elements alone" do
      body = %(<g><defs><linearGradient id="g"><stop offset="0"/></linearGradient></defs><path d="M0 0h4v4H0z" fill="url(#g)"/></g>)
      result = described_class.scan(svg(body))
      expect(result.findings.map(&:code)).not_to include(:disallowed_element)
    end
  end

  describe "nested <use> expansion" do
    it "flags a use bomb as a render DoS" do
      defs = (0..24).map do |i|
        if i.zero?
          %(<rect id="u0" width="1" height="1"/>)
        else
          %(<g id="u#{i}"><use href="#u#{i - 1}"/><use href="#u#{i - 1}"/></g>)
        end
      end.join
      result = described_class.scan(svg("<defs>#{defs}</defs><use href=\"#u24\"/>"), profile: :general)
      expect(result.criticals.map(&:code)).to include(:use_bomb)
    end

    it "flags a recursive <use> reference" do
      body = %(<defs><g id="a"><use href="#b"/></g><g id="b"><use href="#a"/></g></defs><use href="#a"/>)
      result = described_class.scan(svg(body), profile: :general)
      expect(result.warnings.map(&:code)).to include(:use_cycle)
    end

    it "leaves an ordinary single <use> alone" do
      body = %(<defs><rect id="r" width="1" height="1"/></defs><use href="#r"/>)
      result = described_class.scan(svg(body), profile: :general)
      expect(result.findings.map(&:code)).not_to include(:use_bomb, :use_cycle)
    end
  end

  describe "known XSS payloads" do
    payloads = {
      "script element" => %(<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>),
      "svg onload" => %(<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>),
      "anchor javascript uri" => %(<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><text>x</text></a></svg>),
      "animate set href to javascript" => %(<svg xmlns="http://www.w3.org/2000/svg"><a><animate attributeName="href" to="javascript:alert(1)"/></a></svg>),
      "foreignObject html" => %(<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><iframe src="javascript:alert(1)"/></foreignObject></svg>),
      "use external doc" => %(<svg xmlns="http://www.w3.org/2000/svg"><image xlink:href="data:image/svg+xml,<svg onload='alert(1)'/>"/></svg>),
      "billion laughs" => %(<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><svg xmlns="http://www.w3.org/2000/svg"><text>&lol2;</text></svg>)
    }

    payloads.each do |name, payload|
      it "rejects: #{name}" do
        expect(described_class.safe?(payload)).to be(false)
      end
    end
  end
end
