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
