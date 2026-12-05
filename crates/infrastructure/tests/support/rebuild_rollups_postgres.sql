-- PostgreSQL twin of the SQLite rebuild (clear_rollups.sql, the backfill migration,
-- its upstream-time correction, hour_rollups.sql and hold_rollups.sql): empties every
-- rollup, refills it from the raw rows, and marks every minute and every past hour
-- held. It is the SQL reference for the writer's aggregation on PostgreSQL.
DELETE FROM query_log_minute;
DELETE FROM query_log_minute_record_type;
DELETE FROM query_log_minute_block_source;
DELETE FROM query_log_minute_upstream;
DELETE FROM query_log_hour_domain;
DELETE FROM query_log_hour_client;

INSERT INTO query_log_minute
SELECT
    floor(extract(epoch FROM created_at))::BIGINT / 60 * 60,
    query_source,
    COUNT(*),
    COUNT(*) FILTER (WHERE blocked),
    COUNT(*) FILTER (WHERE cache_hit),
    COUNT(*) FILTER (WHERE cache_refresh),
    COUNT(*) FILTER (WHERE NOT cache_hit AND NOT cache_refresh AND NOT blocked),
    COUNT(*) FILTER (WHERE response_status = 'LOCAL_DNS'),
    COUNT(*) FILTER (WHERE response_status IN ('RATE_LIMITED', 'RATE_LIMITED_TC')),
    COUNT(*) FILTER (WHERE blocked
                       AND block_source IN ('dns_rebinding', 'dns_tunneling', 'nxdomain_hijack',
                                            'response_ip_filter', 'dga_detection')),
    COUNT(*) FILTER (WHERE dns64_synthesized),
    COUNT(*) FILTER (WHERE dnssec_status IS NOT NULL),
    COUNT(*) FILTER (WHERE dnssec_status = 'Secure'),
    COUNT(*) FILTER (WHERE dnssec_status = 'Insecure'),
    COUNT(*) FILTER (WHERE dnssec_status = 'Bogus'),
    COUNT(*) FILTER (WHERE dnssec_status = 'Indeterminate'),
    COUNT(response_time_ms),
    COALESCE(SUM(response_time_ms), 0),
    COUNT(response_time_ms) FILTER (WHERE cache_hit),
    COALESCE(SUM(response_time_ms) FILTER (WHERE cache_hit), 0),
    COUNT(response_time_ms) FILTER (WHERE NOT cache_hit AND NOT blocked
                                      AND response_status IS DISTINCT FROM 'LOCAL_DNS'
                                      AND upstream_server IS NOT NULL),
    COALESCE(SUM(response_time_ms) FILTER (WHERE NOT cache_hit AND NOT blocked
                                             AND response_status IS DISTINCT FROM 'LOCAL_DNS'
                                             AND upstream_server IS NOT NULL), 0)
FROM query_log
WHERE created_at IS NOT NULL
GROUP BY 1, 2;

INSERT INTO query_log_minute_record_type
SELECT floor(extract(epoch FROM created_at))::BIGINT / 60 * 60, record_type, COUNT(*)
FROM query_log
WHERE created_at IS NOT NULL AND query_source = 'client'
GROUP BY 1, 2;

INSERT INTO query_log_minute_block_source
SELECT floor(extract(epoch FROM created_at))::BIGINT / 60 * 60, block_source, COUNT(*)
FROM query_log
WHERE created_at IS NOT NULL AND query_source = 'client'
  AND blocked AND block_source IS NOT NULL
GROUP BY 1, 2;

INSERT INTO query_log_minute_upstream
SELECT floor(extract(epoch FROM created_at))::BIGINT / 60 * 60,
       COALESCE(upstream_pool, ''), COALESCE(upstream_server, ''), COUNT(*)
FROM query_log
WHERE created_at IS NOT NULL AND query_source = 'client'
  AND NOT cache_hit AND NOT blocked AND response_status IS DISTINCT FROM 'LOCAL_DNS'
GROUP BY 1, 2, 3;

INSERT INTO query_log_hour_domain
SELECT floor(extract(epoch FROM created_at))::BIGINT / 3600 * 3600, domain, blocked, COUNT(*)
FROM query_log
WHERE created_at IS NOT NULL AND query_source = 'client'
GROUP BY 1, 2, 3;

INSERT INTO query_log_hour_client
SELECT floor(extract(epoch FROM created_at))::BIGINT / 3600 * 3600,
       COALESCE(doh_client_id, client_ip), blocked, COUNT(*)
FROM query_log
WHERE created_at IS NOT NULL AND query_source = 'client'
GROUP BY 1, 2, 3;

UPDATE query_log_rollup_state SET
    minute_since = 0,
    hour_since = 0,
    hour_until = floor(extract(epoch FROM now()))::BIGINT / 3600 * 3600,
    hour_floor = 0;
