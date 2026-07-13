# frozen_string_literal: true

require_relative "version"

module SvgSentinel
  # Builds a SARIF 2.1.0 log from scan results so findings drop straight into
  # GitHub code scanning and other SARIF-aware tooling. Severity maps to SARIF
  # level (critical -> error, warning -> warning); the element path becomes a
  # logical location.
  module Sarif
    module_function

    SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
    INFORMATION_URI = "https://github.com/msuliq/svg_sentinel"

    LEVELS = {critical: "error", warning: "warning"}.freeze

    # entries: an Array of [label, Result].
    def document(entries)
      results = []
      rules = {}

      entries.each do |label, result|
        result.findings.each do |finding|
          rules[finding.code] ||= rule_for(finding)
          results << result_for(label, finding)
        end
      end

      {
        "version" => "2.1.0",
        "$schema" => SCHEMA,
        "runs" => [
          {
            "tool" => {
              "driver" => {
                "name" => "svg_sentinel",
                "version" => SvgSentinel::VERSION,
                "informationUri" => INFORMATION_URI,
                "rules" => rules.values
              }
            },
            "results" => results
          }
        ]
      }
    end

    def rule_for(finding)
      {
        "id" => finding.code.to_s,
        "name" => finding.code.to_s,
        "shortDescription" => {"text" => finding.message},
        "properties" => {"category" => finding.category.to_s}
      }
    end

    def result_for(label, finding)
      location = {
        "physicalLocation" => {
          "artifactLocation" => {"uri" => label}
        }
      }
      if finding.path && !finding.path.empty?
        location["logicalLocations"] = [{"fullyQualifiedName" => finding.path}]
      end

      {
        "ruleId" => finding.code.to_s,
        "level" => LEVELS.fetch(finding.severity, "note"),
        "message" => {"text" => message_text(finding)},
        "locations" => [location]
      }
    end

    def message_text(finding)
      finding.detail ? "#{finding.message} (#{finding.detail})" : finding.message
    end
  end
end
