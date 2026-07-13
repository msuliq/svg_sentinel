# frozen_string_literal: true

require "rexml/document"
require "rexml/formatters/default"
require_relative "rules"
require_relative "scanner"

module SvgSentinel
  # Rewrites an SVG into a safe one, using the same allowlist and scheme rules
  # the Scanner reports against (both mix in Rules, so they cannot disagree).
  #
  # It removes what it can fix - scripting and foreign elements, event-handler
  # and dangerous-URI attributes, and dangerous CSS - and returns the cleaned
  # SVG as a String. When the input carries a *structural* threat that cannot
  # be rewritten safely (a DTD, a use bomb, oversize or malformed input, a
  # non-<svg> root), it returns nil: the caller must reject, not serve.
  #
  # Removal, not repair, is the rule for CSS: a <style> element or style
  # attribute containing anything dangerous is dropped whole rather than
  # partially rewritten, because partial CSS rewriting is where sanitizers leak.
  class Sanitizer
    include Rules

    # Raw finding codes that mean "do not attempt to clean this - reject it".
    UNSANITIZABLE = %i[
      empty_input malformed doctype too_large too_deep too_many_nodes
      too_many_attributes no_root not_svg use_bomb use_cycle
    ].freeze

    def initialize(profile: :strict, allow_external: false, allow_data_uri: false,
      max_bytes: Scanner::DEFAULT_MAX_BYTES, hard_max_bytes: Scanner::DEFAULT_HARD_MAX_BYTES,
      max_depth: Scanner::DEFAULT_MAX_DEPTH, max_nodes: Scanner::DEFAULT_MAX_NODES,
      max_attributes: Scanner::DEFAULT_MAX_ATTRIBUTES)
      @profile = profile
      @allow_external = allow_external
      @allow_data_uri = allow_data_uri
      @scanner_opts = {
        profile: profile, allow_external: allow_external, allow_data_uri: allow_data_uri,
        max_bytes: max_bytes, hard_max_bytes: hard_max_bytes,
        max_depth: max_depth, max_nodes: max_nodes, max_attributes: max_attributes
      }
    end

    # Returns cleaned SVG as a String, or nil when the input cannot be made
    # safe by removal alone.
    def sanitize(svg)
      return nil unless sanitizable?(svg)

      status, utf8 = Rules.to_utf8(svg)
      return nil unless status == :ok

      doc = safe_parse(utf8)
      return nil if doc.nil?

      root = doc.root
      return nil if root.nil? || !root.name.casecmp?("svg")

      strip!(root)
      serialize(doc)
    rescue SystemStackError
      nil
    end

    private

    # The Scanner is the single source of truth for "is this structurally
    # unfixable". Run it with a neutral policy so the raw codes are visible.
    def sanitizable?(svg)
      codes = Scanner.new(**@scanner_opts).scan(svg).findings.map(&:code)
      (codes & UNSANITIZABLE).empty?
    end

    def safe_parse(svg)
      REXML::Document.new(svg)
    rescue StandardError, SystemStackError
      nil
    end

    def strip!(element)
      removals = []
      element.elements.each do |child|
        if remove_element?(child)
          removals << child
        else
          strip!(child)
        end
      end
      removals.each { |child| element.delete_element(child) }

      strip_attributes!(element)
    end

    def remove_element?(element)
      name = element.name.downcase
      return true if script_element?(name) || foreign_element?(name)
      # A SMIL animation aimed at an event handler / href / style is a script
      # injection regardless of profile.
      if animation_element?(name) && sensitive_animation_target?(element.attributes["attributeName"].to_s)
        return true
      end
      if strict? && (name == "image" || animation_element?(name) || !allowed_element?(name))
        return true
      end
      return true if name == "style" && dangerous_style?(element_css(element))

      false
    end

    def strip_attributes!(element)
      removable = []
      element.attributes.each do |name, value|
        lname = name.downcase
        if event_handler_attr?(lname)
          removable << name
        elsif lname == "style" && dangerous_style?(value)
          removable << name
        elsif uri_attribute?(lname) && dangerous_uri?(value)
          removable << name
        elsif lname != "style" && dangerous_style?(value)
          # A url(...) or @import external/scheme reference hidden in a
          # presentation attribute (fill, filter, mask, ...).
          removable << name
        end
      end
      removable.each { |name| element.delete_attribute(name) }
    end

    def dangerous_uri?(value)
      scheme = uri_scheme(value)
      return false if scheme.nil?
      return true if dangerous_scheme?(scheme)

      if scheme == "data"
        return !@allow_data_uri || scriptable_data?(data_uri_media_type(value))
      end

      external_scheme?(scheme) && !@allow_external
    end

    def dangerous_style?(css)
      Rules.dangerous_css?(css, allow_external: @allow_external, allow_data_uri: @allow_data_uri)
    end

    def element_css(element)
      element.texts.join
    end

    def serialize(doc)
      out = +""
      REXML::Formatters::Default.new.write(doc, out)
      out
    end

    def strict?
      @profile == :strict
    end
  end
end
