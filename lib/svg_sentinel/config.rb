# frozen_string_literal: true

require "yaml"
require_relative "errors"

module SvgSentinel
  # Loads scan settings from a `.svg_sentinel.yml` file (or a plain Hash) so a
  # team can pin a profile, a rendering context, size limits, and - most
  # usefully - per-finding severity, without forking the source.
  #
  #   # .svg_sentinel.yml
  #   profile: strict
  #   context: img
  #   allow_external: false
  #   severity:
  #     external_ref: error     # treat as critical in this repo
  #     raster_image: ignore    # we accept raster logos
  #   disabled:
  #     - css_import
  #
  # `to_scan_options` returns a kwargs Hash ready to splat into
  # SvgSentinel.scan. Only keys present in the config are returned, so caller
  # (e.g. CLI) flags can be merged on top and win.
  class Config
    OPTION_KEYS = %i[
      profile context allow_external allow_data_uri
      max_bytes hard_max_bytes max_depth max_nodes max_attributes
    ].freeze

    SYMBOL_KEYS = %i[profile context].freeze

    FILENAME = ".svg_sentinel.yml"

    def self.load_file(path)
      data = YAML.safe_load_file(path) || {}
      raise ConfigError, "#{path}: expected a mapping" unless data.is_a?(Hash)

      new(data)
    rescue Psych::SyntaxError => e
      raise ConfigError, "#{path}: invalid YAML (#{e.message})"
    end

    def self.discover(dir = Dir.pwd)
      path = File.join(dir, FILENAME)
      File.file?(path) ? load_file(path) : new({})
    end

    def initialize(data = {})
      @data = symbolize_keys(data)
    end

    def to_scan_options
      opts = {}
      OPTION_KEYS.each do |key|
        next unless @data.key?(key)

        value = @data[key]
        opts[key] = (SYMBOL_KEYS.include?(key) && value) ? value.to_sym : value
      end
      opts[:severity_overrides] = symbolize_keys(@data[:severity]) if @data.key?(:severity)
      opts[:disabled] = Array(@data[:disabled]).map(&:to_sym) if @data.key?(:disabled)
      opts
    end

    private

    def symbolize_keys(hash)
      (hash || {}).each_with_object({}) { |(k, v), acc| acc[k.to_sym] = v }
    end
  end
end
