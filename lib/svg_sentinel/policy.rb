# frozen_string_literal: true

require_relative "finding"
require_relative "errors"

module SvgSentinel
  # Re-rates raw findings for the situation they will be used in. Two layers,
  # applied in order:
  #
  # 1. Rendering context. The same SVG is dangerous differently depending on
  #    how a browser will run it. Inline <svg> in the DOM has full script and
  #    network power; an SVG loaded through <img src> or CSS background runs in
  #    the browser's "secure static" mode - no scripting, no external
  #    subresources - so those findings, while still worth noting, are not on
  #    their own a reason to reject. Parser-level and denial-of-service
  #    findings (XXE, use bombs, oversize, malformed) are context-independent
  #    and never downgraded.
  #
  # 2. Explicit overrides. A team can force a code to a severity or drop it
  #    entirely from config; this wins over the context rating.
  class Policy
    CONTEXTS = %i[inline standalone img css_background].freeze

    # Codes whose danger depends on the SVG actually scripting or fetching.
    # Neutralised in a secure-static context (img / css_background).
    CONTEXT_SENSITIVE_CODES = %i[
      script_element event_handler script_uri css_script foreign_element
      data_uri external_ref animation animated_attribute
    ].freeze

    SECURE_STATIC_CONTEXTS = %i[img css_background].freeze

    def initialize(context: :inline, overrides: {}, disabled: [])
      @context = context
      @overrides = normalize_overrides(overrides)
      @disabled = Array(disabled).map(&:to_sym)
    end

    def apply(findings)
      findings.filter_map { |finding| rerate(finding) }
    end

    private

    def rerate(finding)
      return nil if @disabled.include?(finding.code)

      severity = effective_severity(finding)
      return nil if severity == :ignore
      return finding if severity == finding.severity

      Finding.new(**finding.to_h.merge(severity: severity))
    end

    # Explicit config override wins; otherwise the context decides.
    def effective_severity(finding)
      return @overrides[finding.code] if @overrides.key?(finding.code)

      context_severity(finding)
    end

    def context_severity(finding)
      return finding.severity unless SECURE_STATIC_CONTEXTS.include?(@context)
      return finding.severity unless CONTEXT_SENSITIVE_CODES.include?(finding.code)

      # Present but inert in a secure-static context: keep it visible, but do
      # not let it make the SVG "unsafe" on its own.
      finding.critical? ? :warning : finding.severity
    end

    def normalize_overrides(overrides)
      (overrides || {}).each_with_object({}) do |(code, level), acc|
        acc[code.to_sym] = normalize_level(level)
      end
    end

    def normalize_level(level)
      case level.to_s
      when "error", "critical" then :critical
      when "warning", "warn" then :warning
      when "ignore", "off", "disabled" then :ignore
      else raise ConfigError, "unknown severity override: #{level.inspect}"
      end
    end
  end
end
