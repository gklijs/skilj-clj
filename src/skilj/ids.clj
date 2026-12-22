(ns skilj.ids
  "Identifiers in the form skilj (Rust) generates them: 32 lowercase hex
  characters from 16 random bytes."
  (:import (java.security SecureRandom)
           (java.time Instant OffsetDateTime ZoneOffset)
           (java.time.temporal ChronoUnit)))

(def ^:private random (SecureRandom.))

(defn token-id
  "A fresh random id, e.g. a command's external id or a correlation id."
  ^String []
  (let [bytes (byte-array 16)]
    (.nextBytes random bytes)
    (apply str (map #(format "%02x" (bit-and % 0xff)) bytes))))

(defn now
  "The current time at the microsecond precision Postgres stores."
  ^OffsetDateTime []
  (OffsetDateTime/ofInstant (.truncatedTo (Instant/now) ChronoUnit/MICROS) ZoneOffset/UTC))

(def correlation-id-max-length
  "The longest correlation or causation id skilj accepts, in characters."
  200)

(defn valid-correlation-id?
  "skilj's `valid_correlation_id`: absent, empty, or at most 200 characters."
  [id]
  (or (nil? id) (and (string? id) (<= (.codePointCount ^String id 0 (count id)) correlation-id-max-length))))

(defn check-correlation-ids!
  "Throws `:correlation-id-too-long` unless both ids are valid."
  [correlation-id causation-id]
  (when-not (and (valid-correlation-id? correlation-id) (valid-correlation-id? causation-id))
    (throw (ex-info (str "correlation_id/causation_id must be at most " correlation-id-max-length " characters")
                    {:skilj/error :correlation-id-too-long}))))

(defn present
  "`id`, or nil when it is absent or empty - skilj treats an empty id as none."
  [id]
  (when (and (string? id) (seq id)) id))
