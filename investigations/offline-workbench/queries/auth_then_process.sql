-- Read-only sequence, not a verdict of malicious activity.
-- Requires the fixed six-digit UTC format guaranteed by normalization. Use integer
-- microseconds (including across UTC days), not rounded Julian day arithmetic.
WITH candidate_events AS (
    SELECT evidence_id, event_id, timestamp_utc, provider, event_code, host, user,
           CAST(strftime('%s', substr(timestamp_utc, 1, 19)) AS INTEGER) * 1000000
               + CAST(substr(timestamp_utc, 21, 6) AS INTEGER) AS utc_us
    FROM events
    WHERE (provider = :auth_provider AND event_code = :auth_code)
       OR (provider = :process_provider AND event_code = :process_code)
)
SELECT a.evidence_id AS auth_evidence_id,
       a.event_id AS auth_event_id,
       a.timestamp_utc AS auth_timestamp_utc,
       p.evidence_id AS process_evidence_id,
       p.event_id AS process_event_id,
       p.timestamp_utc AS process_timestamp_utc,
       p.utc_us - a.utc_us AS delta_us
FROM candidate_events AS a
JOIN candidate_events AS p ON p.host = a.host AND p.user = a.user
WHERE a.provider = :auth_provider AND a.event_code = :auth_code
  AND p.provider = :process_provider AND p.event_code = :process_code
  AND p.utc_us > a.utc_us AND p.utc_us <= a.utc_us + :window_us
ORDER BY a.timestamp_utc, a.event_id, p.timestamp_utc, p.event_id
LIMIT :limit_with_sentinel;
