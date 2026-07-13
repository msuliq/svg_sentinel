# frozen_string_literal: true

require "rexml/streamlistener"
require "rexml/parsers/streamparser"
require "rexml/parsers/baseparser"

module SvgSentinel
  # A streaming (SAX) listener that bounds the *shape* of the document -
  # nesting depth, total element count, per-element attribute count - without
  # ever building a DOM. It runs before the tree parser so a pathologically
  # deep or wide payload is refused early, on a memory-bounded pass, instead of
  # being fully materialised. The byte cap limits raw size; this limits the
  # structural cost that a small byte count can still hide (deep nesting,
  # attribute floods).
  class StructureListener
    include REXML::StreamListener

    LimitExceeded = Class.new(StandardError)

    Breach = Struct.new(:code, :message)

    attr_reader :breach

    def initialize(max_depth:, max_nodes:, max_attributes:)
      @max_depth = max_depth
      @max_nodes = max_nodes
      @max_attributes = max_attributes
      @depth = 0
      @nodes = 0
      @breach = nil
    end

    def tag_start(_name, attributes)
      @nodes += 1
      @depth += 1

      if @max_nodes && @nodes > @max_nodes
        breach!(:too_many_nodes, "document has more than #{@max_nodes} elements")
      end
      if @max_depth && @depth > @max_depth
        breach!(:too_deep, "element nesting is deeper than #{@max_depth} levels")
      end
      if @max_attributes && attributes && attributes.size > @max_attributes
        breach!(:too_many_attributes, "an element has more than #{@max_attributes} attributes")
      end
    end

    def tag_end(_name)
      @depth -= 1
    end

    private

    def breach!(code, message)
      @breach = Breach.new(code, message)
      raise LimitExceeded
    end
  end
end
