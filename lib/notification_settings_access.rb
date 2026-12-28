# frozen_string_literal: true

module NotificationSettingsAccess
  SUPER_ADMIN_EMAIL = 'admin@admin.com'

  # TPMS admins with the notifications settings page and BCC on completed form emails.
  ALLOWED_TPMS_ADMIN_IDS = %w[1179].freeze

  module_function

  def super_admin?(user)
    user&.email == SUPER_ADMIN_EMAIL
  end

  def allowed_account?(account)
    ALLOWED_TPMS_ADMIN_IDS.include?(account&.tpms_admin_id.to_s)
  end
end
