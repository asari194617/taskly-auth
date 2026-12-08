SET NAMES utf8mb4;

INSERT INTO users (email, display_name, is_registered, is_agreed_policies, notification_lang)
VALUES ('qa-login@nagaoka-ct.ac.jp', 'QA テストユーザー', TRUE, TRUE, 'ja'),
       ('qa-smoke@nagaoka-ct.ac.jp', 'QA Smoke Test', TRUE, TRUE, 'en');
