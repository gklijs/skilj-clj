(ns skilj.access-test
  "Black-box specification tests for skilj.access JWT verification and JWKS
  fetching: RSA and IEEE P1363 ECDSA signatures, JWK curve and key-type
  matching, claims validation and :valid-until clamping, and bounded JWKS
  reads that fail closed."
  (:require [clojure.test :refer [deftest is testing]]
            [skilj.access :as access]
            [skilj.json :as json])
  (:import (com.sun.net.httpserver HttpHandler HttpServer)
           (java.io IOException)
           (java.math BigInteger)
           (java.net InetSocketAddress)
           (java.nio.charset StandardCharsets)
           (java.security KeyPairGenerator Signature)
           (java.security.interfaces ECPublicKey RSAPublicKey)
           (java.security.spec ECGenParameterSpec)
           (java.time Duration)
           (java.util Base64)
           (java.util.concurrent CountDownLatch TimeUnit)))

(defn- b64url ^String [^bytes bs]
  (.encodeToString (.withoutPadding (Base64/getUrlEncoder)) bs))

(defn- utf8 ^bytes [^String s]
  (.getBytes s StandardCharsets/UTF_8))

(defn- unsigned-bytes ^bytes [^BigInteger n]
  (let [bs (.toByteArray n)]
    (if (and (> (alength bs) 1) (zero? (aget bs 0)))
      (java.util.Arrays/copyOfRange bs 1 (alength bs))
      bs)))

(defn- fixed-bytes ^bytes [^BigInteger n ^long len]
  (let [bs (.toByteArray n)
        out (byte-array len)]
    (if (> (alength bs) len)
      (System/arraycopy bs (- (alength bs) len) out 0 len)
      (System/arraycopy bs 0 out (- len (alength bs)) (alength bs)))
    out))

(def ^:private rsa-kp
  (delay (.generateKeyPair (doto (KeyPairGenerator/getInstance "RSA") (.initialize 2048)))))

(def ^:private p256-kp
  (delay (.generateKeyPair (doto (KeyPairGenerator/getInstance "EC")
                             (.initialize (ECGenParameterSpec. "secp256r1"))))))

(def ^:private p384-kp
  (delay (.generateKeyPair (doto (KeyPairGenerator/getInstance "EC")
                             (.initialize (ECGenParameterSpec. "secp384r1"))))))

(defn- rsa-jwk [kid kp]
  (let [^RSAPublicKey pub (.getPublic kp)]
    {"kty" "RSA" "use" "sig" "kid" kid
     "n" (b64url (unsigned-bytes (.getModulus pub)))
     "e" (b64url (unsigned-bytes (.getPublicExponent pub)))}))

(defn- ec-jwk [kid crv coord-len kp]
  (let [^ECPublicKey pub (.getPublic kp)
        w (.getW pub)]
    {"kty" "EC" "use" "sig" "kid" kid "crv" crv
     "x" (b64url (fixed-bytes (.getAffineX w) coord-len))
     "y" (b64url (fixed-bytes (.getAffineY w) coord-len))}))

(defn- sign-bytes ^bytes [java-alg kp ^String input]
  (let [sig (doto (Signature/getInstance java-alg)
              (.initSign (.getPrivate kp))
              (.update (utf8 input)))]
    (.sign sig)))

(defn- jwt-with-raw-payload
  [header-map ^String payload-json sign-fn]
  (let [input (str (b64url (utf8 (json/write-str header-map))) "."
                   (b64url (utf8 payload-json)))]
    (str input "." (b64url (sign-fn input)))))

(defn- jwt-with-sig
  [header-map claims-map ^bytes sig]
  (str (b64url (utf8 (json/write-str header-map))) "."
       (b64url (utf8 (json/write-str claims-map))) "."
       (b64url sig)))

(defn- zero-pad-p1363 ^bytes [^bytes raw]
  (let [half (quot (alength raw) 2)
        out (byte-array (+ 2 (alength raw)))]
    (System/arraycopy raw 0 out 1 half)
    (System/arraycopy raw half out (+ 2 half) half)
    out))

(defn- with-jwks-server [handler-fn f]
  (let [server (HttpServer/create (InetSocketAddress. "127.0.0.1" 0) 0)
        hits (atom 0)]
    (.createContext server "/jwks.json"
                    (reify HttpHandler
                      (handle [_ ex]
                        (swap! hits inc)
                        (handler-fn ex))))
    (.start server)
    (try
      (f (str "http://127.0.0.1:" (.getPort (.getAddress server)) "/jwks.json") hits)
      (finally
        (.stop server 0)))))

(defn- static-jwks-handler [body-str]
  (fn [ex]
    (let [bs (utf8 body-str)]
      (.sendResponseHeaders ex 200 (long (alength bs)))
      (with-open [os (.getResponseBody ex)]
        (.write os bs)))))

(defn- make-idp [jwks-url alg]
  (access/identity-provider {:jwks-url jwks-url
                             :issuer "test-issuer"
                             :audiences ["skilj"]
                             :algorithm alg}))

(defn- verify-error [idp token]
  (try
    (access/verify-jwt idp token)
    nil
    (catch clojure.lang.ExceptionInfo e
      (:skilj/error (ex-data e)))))

(defn- now-sec []
  (quot (System/currentTimeMillis) 1000))

(defn- standard-jwks []
  (json/write-str {"keys" [(rsa-jwk "rsa" @rsa-kp)
                           (ec-jwk "p256" "P-256" 32 @p256-kp)
                           (ec-jwk "p384" "P-384" 48 @p384-kp)]}))

(defn- padded-jwks-bytes ^bytes [target-bytes jwk-map]
  (let [prefix (utf8 (str "{\"keys\":[" (json/write-str jwk-map) "]"))
        suffix (utf8 "}")
        pad-len (- target-bytes (alength prefix) (alength suffix))
        _ (assert (not (neg? pad-len)) "target-bytes smaller than minimal JWKS")
        out (byte-array target-bytes)]
    (System/arraycopy prefix 0 out 0 (alength prefix))
    (java.util.Arrays/fill out (alength prefix) (+ (alength prefix) pad-len) (byte 0x20))
    (System/arraycopy suffix 0 out (+ (alength prefix) pad-len) (alength suffix))
    out))

(deftest valid-rsa-and-ecdsa-jwt-verification
  (with-jwks-server (static-jwks-handler (standard-jwks))
    (fn [jwks-url _]
      (let [exp (+ (now-sec) 3600)]
        (doseq [[alg jws-alg java-alg kid kp sub aud]
                [[:rs256 "RS256" "SHA256withRSA" "rsa" @rsa-kp "alice" "skilj"]
                 [:rs384 "RS384" "SHA384withRSA" "rsa" @rsa-kp "alice" "skilj"]
                 [:rs512 "RS512" "SHA512withRSA" "rsa" @rsa-kp "alice" "skilj"]
                 [:es256 "ES256" "SHA256withECDSAinP1363Format" "p256" @p256-kp "bob" ["other" "skilj"]]]]
          (testing (name alg)
            (let [idp (make-idp jwks-url alg)
                  claims {"iss" "test-issuer" "aud" aud "sub" sub "exp" exp}
                  token (jwt-with-raw-payload {"typ" "JWT" "alg" jws-alg "kid" kid}
                                              (json/write-str claims)
                                              #(sign-bytes java-alg kp %))]
              (is (= {:subject sub :valid-until (+ exp 60)}
                     (access/verify-jwt idp token))))))
        (testing "es384 with nbf 0"
          (let [idp (make-idp jwks-url :es384)
                claims {"iss" "test-issuer" "aud" "skilj" "sub" "carol" "exp" exp "nbf" 0}
                token (jwt-with-raw-payload {"typ" "JWT" "alg" "ES384" "kid" "p384"}
                                            (json/write-str claims)
                                            #(sign-bytes "SHA384withECDSAinP1363Format" @p384-kp %))]
            (is (= {:subject "carol" :valid-until (+ exp 60)}
                   (access/verify-jwt idp token)))))
        (testing "es256 with nbf within leeway (now + 55)"
          (let [idp (make-idp jwks-url :es256)
                now (now-sec)
                claims {"iss" "test-issuer" "aud" "skilj" "sub" "dave" "exp" exp "nbf" (+ now 55)}
                token (jwt-with-raw-payload {"typ" "JWT" "alg" "ES256" "kid" "p256"}
                                            (json/write-str claims)
                                            #(sign-bytes "SHA256withECDSAinP1363Format" @p256-kp %))]
            (is (= {:subject "dave" :valid-until (+ exp 60)}
                   (access/verify-jwt idp token)))))))))

(deftest ecdsa-p1363-and-curve-validation
  (with-jwks-server (static-jwks-handler (standard-jwks))
    (fn [jwks-url _]
      (let [exp (+ (now-sec) 3600)
            claims {"iss" "test-issuer" "aud" "skilj" "sub" "alice" "exp" exp}
            payload (json/write-str claims)
            sign-input (fn [header-map]
                         (str (b64url (utf8 (json/write-str header-map))) "."
                              (b64url (utf8 payload))))
            idp-256 (make-idp jwks-url :es256)
            idp-384 (make-idp jwks-url :es384)
            idp-rs256 (make-idp jwks-url :rs256)
            h256 {"typ" "JWT" "alg" "ES256" "kid" "p256"}
            h384 {"typ" "JWT" "alg" "ES384" "kid" "p384"}
            raw-256 (sign-bytes "SHA256withECDSAinP1363Format" @p256-kp (sign-input h256))
            raw-384 (sign-bytes "SHA384withECDSAinP1363Format" @p384-kp (sign-input h384))]
        (testing "zero-padded P1363 signatures are rejected"
          (is (= :jwt-verification-failed
                 (verify-error idp-256 (jwt-with-sig h256 claims (zero-pad-p1363 raw-256)))))
          (is (= :jwt-verification-failed
                 (verify-error idp-384 (jwt-with-sig h384 claims (zero-pad-p1363 raw-384))))))
        (testing "wrong-curve EC JWKs fail with :jwt-verification-failed"
          (let [h-wrong-384 {"typ" "JWT" "alg" "ES256" "kid" "p384"}
                h-wrong-256 {"typ" "JWT" "alg" "ES384" "kid" "p256"}]
            (is (= :jwt-verification-failed
                   (verify-error idp-256
                                 (jwt-with-raw-payload h-wrong-384 payload
                                                       #(sign-bytes "SHA256withECDSAinP1363Format" @p384-kp %)))))
            (is (= :jwt-verification-failed
                   (verify-error idp-384
                                 (jwt-with-raw-payload h-wrong-256 payload
                                                       #(sign-bytes "SHA384withECDSAinP1363Format" @p256-kp %)))))))
        (testing "empty, 1-byte, odd-length, wrong-length, and all-zero signatures"
          (doseq [[label bs] [["empty" (byte-array 0)]
                              ["1-byte" (byte-array [1])]
                              ["63-byte" (byte-array 63)]
                              ["65-byte" (byte-array 65)]
                              ["32-byte" (byte-array 32)]
                              ["96-byte" (byte-array 96)]
                              ["all-zero-64" (byte-array 64)]]]
            (is (= :jwt-verification-failed
                   (verify-error idp-256 (jwt-with-sig h256 claims bs)))
                (str "es256 " label)))
          (doseq [[label bs] [["empty" (byte-array 0)]
                              ["1-byte" (byte-array [1])]
                              ["95-byte" (byte-array 95)]
                              ["97-byte" (byte-array 97)]
                              ["32-byte" (byte-array 32)]
                              ["64-byte" (byte-array 64)]
                              ["all-zero-96" (byte-array 96)]]]
            (is (= :jwt-verification-failed
                   (verify-error idp-384 (jwt-with-sig h384 claims bs)))
                (str "es384 " label))))
        (testing "DER-encoded ECDSA signatures are rejected under :es256 and :es384"
          (is (= :jwt-verification-failed
                 (verify-error idp-256
                               (jwt-with-raw-payload h256 payload
                                                     #(sign-bytes "SHA256withECDSA" @p256-kp %)))))
          (is (= :jwt-verification-failed
                 (verify-error idp-384
                               (jwt-with-raw-payload h384 payload
                                                     #(sign-bytes "SHA384withECDSA" @p384-kp %))))))
        (testing "key-type mismatch between JWK and algorithm"
          (is (= :jwt-verification-failed
                 (verify-error idp-256
                               (jwt-with-raw-payload {"typ" "JWT" "alg" "ES256" "kid" "rsa"} payload
                                                     #(sign-bytes "SHA256withRSA" @rsa-kp %)))))
          (is (= :jwt-verification-failed
                 (verify-error idp-384
                               (jwt-with-raw-payload {"typ" "JWT" "alg" "ES384" "kid" "rsa"} payload
                                                     #(sign-bytes "SHA384withRSA" @rsa-kp %)))))
          (is (= :jwt-verification-failed
                 (verify-error idp-rs256
                               (jwt-with-raw-payload {"typ" "JWT" "alg" "RS256" "kid" "p256"} payload
                                                     #(sign-bytes "SHA256withECDSAinP1363Format" @p256-kp %))))))))))

(deftest jwt-claims-validation-and-valid-until-clamp
  (with-jwks-server (static-jwks-handler (standard-jwks))
    (fn [jwks-url _]
      (let [idp (make-idp jwks-url :rs256)
            hdr {"typ" "JWT" "alg" "RS256" "kid" "rsa"}
            sign-raw (fn [^String payload-json]
                       (jwt-with-raw-payload hdr payload-json #(sign-bytes "SHA256withRSA" @rsa-kp %)))
            huge-int (str "1" (apply str (repeat 400 "0")))]
        (testing "non-object JSON claim payloads fail with :jwt-verification-failed"
          (doseq [raw ["null" "[]" "\"s\"" "123" "true"]]
            (is (= :jwt-verification-failed (verify-error idp (sign-raw raw))) raw)))
        (testing "negative, non-finite, overflowing, and non-numeric exp values fail"
          (doseq [exp-json ["-1" "1e500" huge-int "null" "\"123\"" "true" "[]" "{}"]]
            (let [payload (str "{\"iss\":\"test-issuer\",\"aud\":\"skilj\",\"sub\":\"alice\",\"exp\":" exp-json "}")]
              (is (= :jwt-verification-failed (verify-error idp (sign-raw payload)))
                  (str "exp=" exp-json)))))
        (testing "large finite exp values clamp :valid-until to u32::MAX + leeway (4294967355)"
          (doseq [exp-json [(str Long/MAX_VALUE) "1e20" "1e308"]]
            (let [payload (str "{\"iss\":\"test-issuer\",\"aud\":\"skilj\",\"sub\":\"alice\",\"exp\":" exp-json "}")]
              (is (= {:subject "alice" :valid-until 4294967355}
                     (access/verify-jwt idp (sign-raw payload)))
                  (str "exp=" exp-json)))))
        (testing "absent, zero, and leeway-window nbf values succeed"
          (let [exp (+ (now-sec) 3600)]
            (is (= {:subject "alice" :valid-until (+ exp 60)}
                   (access/verify-jwt idp (sign-raw (json/write-str {"iss" "test-issuer" "aud" "skilj"
                                                                     "sub" "alice" "exp" exp})))))
            (is (= {:subject "alice" :valid-until (+ exp 60)}
                   (access/verify-jwt idp (sign-raw (json/write-str {"iss" "test-issuer" "aud" "skilj"
                                                                     "sub" "alice" "exp" exp "nbf" 0})))))
            (let [now (now-sec)]
              (is (= {:subject "alice" :valid-until (+ exp 60)}
                     (access/verify-jwt idp (sign-raw (json/write-str {"iss" "test-issuer" "aud" "skilj"
                                                                       "sub" "alice" "exp" exp
                                                                       "nbf" (+ now 55)}))))))))
        (testing "present null, non-numeric, negative, non-finite, and immature nbf values fail"
          (let [now (now-sec)
                exp (+ now 3600)]
            (doseq [nbf-json ["null" "\"123\"" "true" "[]" "{}" "-1" "1e500" huge-int (str (+ now 120)) "1e308"]]
              (let [payload (str "{\"iss\":\"test-issuer\",\"aud\":\"skilj\",\"sub\":\"alice\",\"exp\":" exp
                                 ",\"nbf\":" nbf-json "}")]
                (is (= :jwt-verification-failed (verify-error idp (sign-raw payload)))
                    (str "nbf=" nbf-json))))))))))

(deftest jwks-refetch-capped-and-fails-closed
  (let [max-bytes (* 2 1024 1024)
        exp (+ (now-sec) 3600)
        valid-jwt (jwt-with-raw-payload {"typ" "JWT" "alg" "RS256" "kid" "rsa"}
                                        (json/write-str {"iss" "test-issuer" "aud" "skilj"
                                                         "sub" "alice" "exp" exp})
                                        #(sign-bytes "SHA256withRSA" @rsa-kp %))
        assert-failed-closed (fn [label idp hits]
                               (is (= :jwks-fetch-failed (verify-error idp valid-jwt)) label)
                               (is (nil? (:fetched-at @(:cache idp))) (str label " leaves :fetched-at nil"))
                               (let [hits-after-first @hits]
                                 (is (= :unknown-signing-key (verify-error idp valid-jwt))
                                     (str label " keeps 5s :last-refetch throttle"))
                                 (is (= hits-after-first @hits)
                                     (str label " does not refetch again within 5s"))))]
    (testing "Content-Length 2097153 fails closed without buffering"
      (let [total (inc max-bytes)
            prefix (utf8 (str "{\"keys\":[" (json/write-str (rsa-jwk "rsa" @rsa-kp)) "]"))
            spaces (byte-array 65536 (byte 0x20))]
        (with-jwks-server
          (fn [ex]
            (.sendResponseHeaders ex 200 (long total))
            (try
              (with-open [os (.getResponseBody ex)]
                (.write os prefix)
                (loop [remaining (- total (alength prefix) 1)]
                  (when (pos? remaining)
                    (let [n (int (min remaining (alength spaces)))]
                      (.write os spaces 0 n)
                      (recur (- remaining n)))))
                (.write os (int \})))
              (catch IOException _ nil)))
          (fn [url hits]
            (assert-failed-closed "content-length 2097153" (make-idp url :rs256) hits)))))
    (testing "chunked stream exceeding 2 MiB cancels early and fails closed"
      (let [target (* 16 1024 1024)
            bytes-sent (atom 0)
            prefix (utf8 (str "{\"keys\":[" (json/write-str (rsa-jwk "rsa" @rsa-kp)) "]"))
            spaces (byte-array 65536 (byte 0x20))]
        (with-jwks-server
          (fn [ex]
            (.sendResponseHeaders ex 200 0)
            (try
              (with-open [os (.getResponseBody ex)]
                (.write os prefix)
                (swap! bytes-sent + (alength prefix))
                (loop [remaining (- target (alength prefix) 1)]
                  (when (pos? remaining)
                    (let [n (int (min remaining (alength spaces)))]
                      (.write os spaces 0 n)
                      (swap! bytes-sent + n)
                      (recur (- remaining n)))))
                (.write os (int \}))
                (swap! bytes-sent inc))
              (catch IOException _ nil)))
          (fn [url hits]
            (assert-failed-closed "chunked >2 MiB" (make-idp url :rs256) hits)
            (is (< @bytes-sent (* 8 1024 1024))
                (str "expected early abort before 8 MiB, sent " @bytes-sent " bytes"))))))
    (testing "stalled response body times out under total fetch deadline"
      (let [release (CountDownLatch. 1)
            timeout-var (resolve 'skilj.access/jwks-fetch-timeout)]
        (when timeout-var
          (is (= (Duration/ofSeconds 10) @timeout-var)))
        (with-jwks-server
          (fn [ex]
            (.sendResponseHeaders ex 200 0)
            (try
              (with-open [os (.getResponseBody ex)]
                (.write os (utf8 "{"))
                (.flush os)
                (.await release 2000 TimeUnit/MILLISECONDS)
                (.write os (utf8 (str "\"keys\":[" (json/write-str (rsa-jwk "rsa" @rsa-kp)) "]}"))))
              (catch IOException _ nil)))
          (fn [url hits]
            (try
              (let [idp (make-idp url :rs256)
                    start-ms (System/currentTimeMillis)
                    run-check #(assert-failed-closed "stalled body" idp hits)]
                (if timeout-var
                  (with-redefs-fn {timeout-var (Duration/ofMillis 400)} run-check)
                  (run-check))
                (is (< (- (System/currentTimeMillis) start-ms) 1500)))
              (finally
                (.countDown release)))))))
    (testing "exact 2097152-byte space-padded valid JWKS succeeds"
      (let [bs (padded-jwks-bytes max-bytes (rsa-jwk "rsa" @rsa-kp))]
        (is (= max-bytes (alength bs)))
        (with-jwks-server
          (fn [ex]
            (.sendResponseHeaders ex 200 (long (alength bs)))
            (with-open [os (.getResponseBody ex)]
              (.write os bs)))
          (fn [url _]
            (is (= {:subject "alice" :valid-until (+ exp 60)}
                   (access/verify-jwt (make-idp url :rs256) valid-jwt)))))))
    (testing "malformed JSON, non-object JSON, non-array keys, and HTTP 500 fail closed"
      (doseq [[label body-str] [["malformed JSON" "{not json"]
                                ["array JSON" "[]"]
                                ["null JSON" "null"]
                                ["number JSON" "123"]
                                ["string JSON" "\"x\""]
                                ["missing keys" "{}"]
                                ["null keys" "{\"keys\":null}"]
                                ["object keys" "{\"keys\":{}}"]
                                ["string keys" "{\"keys\":\"bad\"}"]
                                ["number keys" "{\"keys\":123}"]]]
        (with-jwks-server (static-jwks-handler body-str)
          (fn [url hits]
            (assert-failed-closed label (make-idp url :rs256) hits))))
      (with-jwks-server
        (fn [ex]
          (.sendResponseHeaders ex 500 -1)
          (.close ex))
        (fn [url hits]
          (assert-failed-closed "HTTP 500" (make-idp url :rs256) hits))))
    (testing "mixed non-map, non-string-kid, and bad-key entries are skipped"
      (let [mixed (json/write-str {"keys" [nil 123 "bad"
                                           {"kid" 123 "kty" "RSA"
                                            "n" (get (rsa-jwk "rsa" @rsa-kp) "n")
                                            "e" (get (rsa-jwk "rsa" @rsa-kp) "e")}
                                           {"kid" "bad-curve" "kty" "EC" "crv" "P-999" "x" "AA" "y" "AA"}
                                           (rsa-jwk "rsa" @rsa-kp)]})]
        (with-jwks-server (static-jwks-handler mixed)
          (fn [url _]
            (let [idp (make-idp url :rs256)]
              (is (= {:subject "alice" :valid-until (+ exp 60)}
                     (access/verify-jwt idp valid-jwt)))
              (let [numeric-kid-jwt (jwt-with-raw-payload
                                     {"typ" "JWT" "alg" "RS256" "kid" 123}
                                     (json/write-str {"iss" "test-issuer" "aud" "skilj"
                                                      "sub" "alice" "exp" exp})
                                     #(sign-bytes "SHA256withRSA" @rsa-kp %))]
                (is (= :unknown-signing-key (verify-error idp numeric-kid-jwt)))))))))))

(deftest jwks-refetch-rejects-trailing-garbage-and-multiple-values
  (let [exp (+ (now-sec) 3600)
        valid-jwt (jwt-with-raw-payload {"typ" "JWT" "alg" "RS256" "kid" "rsa"}
                                        (json/write-str {"iss" "test-issuer" "aud" "skilj"
                                                         "sub" "alice" "exp" exp})
                                        #(sign-bytes "SHA256withRSA" @rsa-kp %))]
    (testing "trailing garbage and multiple JSON values fail closed without updating cache"
      (doseq [[label body-str] [["trailing garbage" "{\"keys\":[]}garbage"]
                                ["multiple objects" "{\"keys\":[]}{}"]
                                ["trailing number" "{\"keys\":[]} 123"]
                                ["trailing boolean" "{\"keys\":[]} true"]
                                ["trailing null" "{\"keys\":[]} null"]
                                ["trailing array" "{\"keys\":[]} []"]]]
        (with-jwks-server (static-jwks-handler body-str)
          (fn [url hits]
            (let [fresh-idp (make-idp url :rs256)]
              (is (= :jwks-fetch-failed (verify-error fresh-idp valid-jwt)) label)
              (is (nil? (:fetched-at @(:cache fresh-idp))) (str label " keeps :fetched-at nil"))
              (is (= {} (:keys @(:cache fresh-idp))) (str label " keeps :keys empty"))
              (let [hits-after-first @hits]
                (is (= :unknown-signing-key (verify-error fresh-idp valid-jwt))
                    (str label " keeps 5s :last-refetch throttle"))
                (is (= hits-after-first @hits)
                    (str label " does not refetch again within 5s"))))
            (let [stale-idp (make-idp url :rs256)
                  stale-at (- (System/currentTimeMillis) 301000)
                  cached-keys {"existing" (.getPublic @rsa-kp)}]
              (reset! (:cache stale-idp) {:keys cached-keys :fetched-at stale-at :last-refetch nil})
              (is (= :jwks-fetch-failed (verify-error stale-idp valid-jwt)) (str label " stale cache"))
              (is (= stale-at (:fetched-at @(:cache stale-idp))) (str label " preserves :fetched-at"))
              (is (= cached-keys (:keys @(:cache stale-idp))) (str label " preserves :keys")))))))
    (testing "trailing JSON whitespace remains valid"
      (let [body-str (str "{\"keys\":[" (json/write-str (rsa-jwk "rsa" @rsa-kp)) "]}   \n\t")]
        (with-jwks-server (static-jwks-handler body-str)
          (fn [url _]
            (is (= {:subject "alice" :valid-until (+ exp 60)}
                   (access/verify-jwt (make-idp url :rs256) valid-jwt)))))))))
