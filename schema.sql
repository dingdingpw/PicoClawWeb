CREATE TABLE IF NOT EXISTS `pico_webchat_sessions` (
  `id` VARCHAR(64) NOT NULL,
  `user_key` VARCHAR(191) NOT NULL,
  `pico_session_id` VARCHAR(64) NOT NULL,
  `title` VARCHAR(255) NOT NULL,
  `created_at` VARCHAR(32) NOT NULL,
  `updated_at` VARCHAR(32) NOT NULL,
  PRIMARY KEY (`id`),
  KEY `idx_user_updated_at` (`user_key`, `updated_at`),
  KEY `idx_user_created_at` (`user_key`, `created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `pico_webchat_messages` (
  `row_id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `id` VARCHAR(64) NOT NULL,
  `session_id` VARCHAR(64) NOT NULL,
  `message_id` VARCHAR(191) DEFAULT NULL,
  `role` VARCHAR(32) NOT NULL,
  `name` VARCHAR(255) NOT NULL,
  `content` LONGTEXT NOT NULL,
  `created_at` VARCHAR(32) NOT NULL,
  PRIMARY KEY (`row_id`),
  UNIQUE KEY `uniq_message_row_id` (`id`),
  KEY `idx_session_row` (`session_id`, `row_id`),
  KEY `idx_session_message_id` (`session_id`, `message_id`),
  CONSTRAINT `fk_pico_webchat_messages_session` FOREIGN KEY (`session_id`) REFERENCES `pico_webchat_sessions` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `pico_webchat_password_overrides` (
  `username_key` VARCHAR(191) NOT NULL,
  `username` VARCHAR(191) NOT NULL,
  `password_hash` VARCHAR(255) NOT NULL,
  `updated_at` VARCHAR(32) NOT NULL,
  PRIMARY KEY (`username_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;