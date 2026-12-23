-- Exact pair count without producing pairs. Match the predicates and integer UTC
-- conversion in auth_then_process.sql; each auth contributes its process count.
WITH candidate_events AS (
    SELECT host, user, (provider = :auth_provider AND event_code = :auth_code) AS is_auth,
           CAST(strftime('%s', substr(timestamp_utc, 1, 19)) AS INTEGER) * 1000000
               + CAST(substr(timestamp_utc, 21, 6) AS INTEGER) AS utc_us
    FROM events
    WHERE (provider = :auth_provider AND event_code = :auth_code)
       OR (provider = :process_provider AND event_code = :process_code)
), window_counts AS (
    SELECT is_auth,
           COUNT(CASE WHEN NOT is_auth THEN 1 END) OVER (
               PARTITION BY host, user ORDER BY utc_us
               RANGE BETWEEN 1 FOLLOWING AND :window_us FOLLOWING
           ) AS following_processes
    FROM candidate_events
)
SELECT COALESCE(SUM(following_processes), 0) FROM window_counts WHERE is_auth;