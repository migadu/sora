-- Message bodies a reader found missing from S3 (NoSuchKey) although messages of the
-- account that point at them are marked uploaded: content that is gone. One row per
-- account and S3 object (domain/localpart/hash); the copies of a message in several
-- mailboxes share it. IMAP, POP3 and the HTTP API record a miss here and go on
-- answering as before (IMAP with empty sections).
-- sora-admin verify missing-bodies lists the rows, checks each object again and, with
-- --fix, expunges the account's messages whose object is still missing. The cleaner does
-- the same for old rows when [cleanup] expunge_missing_bodies_after is set.
CREATE TABLE missing_bodies (
    account_id bigint NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    s3_domain text NOT NULL,
    s3_localpart text NOT NULL,
    content_hash character varying(64) NOT NULL,
    first_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    last_seen_at timestamp with time zone DEFAULT now() NOT NULL,
    seen_count bigint DEFAULT 1 NOT NULL,
    PRIMARY KEY (account_id, s3_domain, s3_localpart, content_hash)
);
