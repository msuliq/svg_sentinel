# frozen_string_literal: true

module SvgSentinel
  # One thing the scanner noticed.
  #
  # Two orthogonal axes describe a finding:
  #
  # * severity - :critical (unsafe to render or embed as-is) or :warning
  #   (worth a second look, but not on its own a reason to reject).
  # * category - :security (an actual attack surface: scripts, XXE, script
  #   URIs, external references) or :policy (a brand-mark / strict-profile
  #   house rule such as animation, raster images, or size).
  #
  # `safe?` keys off severity; the category lets a caller separate genuine
  # security signals from profile-compliance noise.
  #
  # `path` is the slash-joined element path where the finding occurred
  # (e.g. "svg/g/script"), or nil for document-level findings.
  Finding = Struct.new(:code, :severity, :category, :message, :detail, :path, keyword_init: true) do
    def critical?
      severity == :critical
    end

    def warning?
      severity == :warning
    end

    def security?
      category == :security
    end

    def policy?
      category == :policy
    end

    def to_h
      {code: code, severity: severity, category: category, message: message, detail: detail, path: path}
    end
  end
end
