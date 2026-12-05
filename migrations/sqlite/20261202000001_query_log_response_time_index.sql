-- response_time_ms is historically named in milliseconds but stores microseconds.
-- Keep the column name for compatibility and index the client log's response-time
-- sort and filter paths. SQLite orders NULL last in DESC indexes; ASC uses the
-- explicit IS NULL expression to keep NULL last. Trailing created_at lets SQLite
-- filter the time window before reading table rows.
CREATE INDEX IF NOT EXISTS idx_query_log_client_response_time
    ON query_log(query_source, response_time_ms DESC, id DESC, created_at);

CREATE INDEX IF NOT EXISTS idx_query_log_client_response_time_asc
    ON query_log(query_source, (response_time_ms IS NULL), response_time_ms ASC, id ASC, created_at);
