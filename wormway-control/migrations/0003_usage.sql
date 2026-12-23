-- What went through each listener within an hour, by consumer. The hours of a day that is long
-- past are summed up as its noon in UTC, which most of the world has on the same date.
CREATE TABLE usage (
    -- When the hour started, in seconds since 1970.
    hour        INTEGER NOT NULL,
    -- The consumer, or nothing for clients that nobody knows.
    consumer    TEXT    NOT NULL,
    listener    TEXT    NOT NULL,
    -- The bytes from the clients and those to them.
    upload      INTEGER NOT NULL,
    download    INTEGER NOT NULL,
    -- The connections, or the requests over HTTP.
    connections INTEGER NOT NULL,
    PRIMARY KEY (hour, consumer, listener)
) WITHOUT ROWID;

-- What consumers had used in the period of their quota when it was last reset, which does not
-- count towards the quota any longer.
CREATE TABLE quota_resets (
    consumer TEXT    PRIMARY KEY,
    -- When the period started, in seconds since 1970.
    since    INTEGER NOT NULL,
    -- The bytes both ways.
    used     INTEGER NOT NULL
) WITHOUT ROWID;
