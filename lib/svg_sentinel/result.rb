# frozen_string_literal: true

module SvgSentinel
  # The outcome of a scan: the list of findings and a few convenience
  # predicates. "Safe" means no critical findings; warnings do not, on their
  # own, make an SVG unsafe to render.
  class Result
    attr_reader :findings

    def initialize(findings)
      @findings = findings
    end

    def safe?
      criticals.empty?
    end

    def critical?
      !criticals.empty?
    end

    def warnings
      @findings.select(&:warning?)
    end

    def criticals
      @findings.select(&:critical?)
    end

    # Genuine attack-surface findings (scripts, XXE, script/data URIs, external
    # references), regardless of severity.
    def security_findings
      @findings.select(&:security?)
    end

    # Brand-mark / strict-profile house-rule findings (animation, raster
    # images, size, elements outside the strict allowlist).
    def policy_findings
      @findings.select(&:policy?)
    end

    def to_h
      {
        safe: safe?,
        findings: @findings.map(&:to_h)
      }
    end
  end
end
