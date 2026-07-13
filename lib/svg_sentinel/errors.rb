# frozen_string_literal: true

module SvgSentinel
  # Base class for all errors this library raises deliberately.
  class Error < StandardError; end

  # Raised for a bad configuration or option: an unparseable config file, a
  # config that is not a mapping, or an unknown severity override. Distinct
  # from a programming ArgumentError so the CLI can report config problems
  # cleanly (exit 2) without swallowing genuine internal errors.
  class ConfigError < Error; end
end
