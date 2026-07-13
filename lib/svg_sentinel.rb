# frozen_string_literal: true

require_relative "svg_sentinel/version"
require_relative "svg_sentinel/errors"
require_relative "svg_sentinel/rules"
require_relative "svg_sentinel/finding"
require_relative "svg_sentinel/result"
require_relative "svg_sentinel/policy"
require_relative "svg_sentinel/scanner"
require_relative "svg_sentinel/sanitizer"

# SvgSentinel lints untrusted SVG before you render or embed it. It flags the
# constructs that make SVG dangerous - scripts, event handlers, javascript:
# URIs, foreign objects, external references, and XXE via DOCTYPE or ENTITY -
# and, in its strict profile, the extras that a brand-mark logo (BIMI-style)
# must not contain, such as animation and raster images.
#
#   result = SvgSentinel.scan(svg_string)
#   result.safe?      # => false
#   result.findings   # => [#<Finding code=:script_element severity=:critical ...>]
#
# Findings are re-rated for a rendering context (:inline by default, or :img /
# :css_background where a browser runs SVG without scripting). To clean rather
# than reject, use SvgSentinel.sanitize, which rewrites the SVG or returns nil
# when the threat is structural and cannot be safely rewritten.
module SvgSentinel
  module_function

  # Scan an SVG string and return a Result. Options are passed through to
  # Scanner: profile (:strict or :general), allow_external, allow_data_uri,
  # max_bytes (soft brand-mark warning), hard_max_bytes (hard refuse-to-parse
  # cap), max_depth / max_nodes / max_attributes (structural limits), context
  # (:inline, :standalone, :img, :css_background), severity_overrides, disabled.
  def scan(svg, **options)
    Scanner.new(**options).scan(svg)
  end

  # Convenience predicate: true when the SVG has no critical findings.
  def safe?(svg, **options)
    scan(svg, **options).safe?
  end

  # Rewrite an SVG into a safe one. Returns cleaned SVG as a String, or nil
  # when the input carries a structural threat that cannot be rewritten
  # (DTD/XXE, use bomb, oversize, malformed, non-<svg> root). Options: profile,
  # allow_external, allow_data_uri, and the size/structural limits.
  def sanitize(svg, **options)
    Sanitizer.new(**options).sanitize(svg)
  end
end
