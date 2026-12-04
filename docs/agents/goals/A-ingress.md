# Goal A: Gateway, intake, notifier (M4)

GitHub PVR App webhook (HMAC verify, replay window), HackerOne, generic JSON, IMAP poller → intake →
`Report` proto, attachment extraction with bomb limits, NATS JetStream publish. Notifier: GitHub advisory
comment, email templates, Slack/webhook. Acceptance: comment posted on a PVR advisory in a test repo.
