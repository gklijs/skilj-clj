(ns skilj.tokens-test
  (:require [clojure.test :refer [deftest is]]
            [skilj.tokens :as tokens]))

(deftest secrets-are-stored-as-skilj-stores-them
  ;; base64 (standard, padded) of SHA-256, as skilj's hash_secret
  (is (= "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=" (tokens/hash-secret "abc")))
  (is (= "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=" (tokens/hash-secret ""))))

(deftest secrets-are-64-hex-characters
  (let [s (tokens/generate-secret)]
    (is (re-matches #"[0-9a-f]{64}" s))
    (is (not= s (tokens/generate-secret)))))
