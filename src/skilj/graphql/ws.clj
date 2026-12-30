(ns skilj.graphql.ws
  "GraphQL over WebSocket, as skilj-graphql serves it on `GET /graphql`
  (async-graphql's transport): the `graphql-transport-ws` protocol and the
  older `graphql-ws`, chosen by `Sec-WebSocket-Protocol`. The caller is the
  Role a `connection_init` payload's `Authorization: Bearer <jwt>` names,
  or anonymous without one; it is checked again for every operation.

  The server closes a connection with skilj's codes: 4408 when no
  `connection_init` arrives within the engine's `:websocket-init-timeout`
  (10 seconds), 4403 when the credential expires, 4401 when the Role is
  revoked (checked every few seconds), and it pings every
  `:websocket-ping-interval` (30 seconds), dropping a peer silent for twice
  that. Each connection runs at most `:max-subscriptions-per-connection`
  (100) subscriptions (`too_many_subscriptions`); see
  `skilj.graphql.limits`."
  (:require [clojure.string :as str]
            [clojure.tools.logging :as log]
            [org.httpkit.server :as hk]
            [skilj.access :as access]
            [skilj.db :as db]
            [skilj.graphql :as g]
            [skilj.graphql.limits :as limits]
            [skilj.json :as json]
            [skilj.rest :as rest]
            [skilj.rest.body :as body])
  (:import (java.util.concurrent Executors ScheduledExecutorService ThreadFactory TimeUnit)
           (org.httpkit.server AsyncChannel Frame$PingFrame)))

(def protocols
  "The subprotocols, as async-graphql names them: `graphql-transport-ws`
  (the graphql-ws library's protocol) and `graphql-ws` (the older
  subscriptions-transport-ws protocol)."
  #{"graphql-transport-ws" "graphql-ws"})

(def ^:private role-check-ms 5000)

(defonce ^:private ^ScheduledExecutorService timers
  (Executors/newScheduledThreadPool 2 (reify ThreadFactory
                                        (newThread [_ r] (doto (Thread. ^Runnable r "skilj-websocket-timer")
                                                           (.setDaemon true))))))

(defn- protocol-of
  "The first subprotocol the request offers that skilj speaks."
  [request]
  (some->> (get-in request [:headers "sec-websocket-protocol"])
           (#(str/split % #","))
           (map str/trim)
           (some #(some (fn [p] (when (.equalsIgnoreCase ^String p %) p)) protocols))))

(defn- send-json! [ch m] (hk/send! ch (json/write-ordered m) false))

(def ^:private channel-field
  (memoize (fn [^String name] (doto (.getDeclaredField AsyncChannel name) (.setAccessible true)))))

(defn- close!
  "Closes the connection with `code` and `reason` in the close frame, as
  skilj does (http-kit's own `serverClose` sends no reason)."
  [state ^AsyncChannel ch code ^String reason]
  (when (compare-and-set! (:closing state) false true)
    (try
      (let [reason-bytes (.getBytes reason "UTF-8")
            payload (doto (java.nio.ByteBuffer/allocate (+ 2 (alength reason-bytes)))
                      (.putShort (short code))
                      (.put reason-bytes))]
        (.tryWrite ^org.httpkit.server.HttpServer (.get ^java.lang.reflect.Field (channel-field "server") ch)
                   ^java.nio.channels.SelectionKey (.get ^java.lang.reflect.Field (channel-field "key") ch)
                   ^"[Ljava.nio.ByteBuffer;" (into-array java.nio.ByteBuffer
                                                         [(org.httpkit.HttpUtils/WsEncode (byte 8) (.array payload))])))
      (catch Exception e (log/debug e "skilj: writing a websocket close frame failed")))
    (.serverClose ch (int code))))

(defn- cancel-all! [state]
  (doseq [[_ cancel] @(:streams state)] (try (cancel) (catch Exception _ nil)))
  (reset! (:streams state) {})
  (doseq [f @(:timers state)] (.cancel ^java.util.concurrent.Future f false)))

(defn- schedule! [state ms f]
  (let [fut (.schedule timers ^Runnable (fn [] (try (f) (catch Throwable t (log/warn t "skilj: a websocket timer failed"))))
                       (long ms) TimeUnit/MILLISECONDS)]
    (swap! (:timers state) conj fut)
    fut))

(defn- every! [state ms f]
  (let [fut (.scheduleWithFixedDelay timers ^Runnable (fn [] (try (f) (catch Throwable t (log/warn t "skilj: a websocket timer failed"))))
                                     (long ms) (long ms) TimeUnit/MILLISECONDS)]
    (swap! (:timers state) conj fut)
    fut))

(defn- role-active? [engine role-id]
  (= "active" (:status (db/query-one (:ds engine) ["SELECT status FROM roles WHERE id = ?" role-id]))))

(defn- watch-role!
  "skilj's monitor of an authenticated connection: closed when the
  credential expires (4403) or the Role is revoked (4401)."
  [engine state ch role-id valid-until]
  (when valid-until
    (schedule! state (max 0 (- (if (instance? java.time.Instant valid-until)
                                 (.toEpochMilli ^java.time.Instant valid-until)
                                 (* 1000 (long valid-until)))
                               (System/currentTimeMillis)))
               #(close! state ch 4403 "credential expired")))
  (every! state role-check-ms
          #(try (when-not (role-active? engine role-id) (close! state ch 4401 "role revoked"))
                (catch Exception _ (close! state ch 1011 "internal error")))))

(defn- init-caller
  "The caller a `connection_init` payload names: `{:role .. :valid-until ..}`,
  nil for an anonymous one; throws ex-info with the message the connection
  is refused with."
  [engine payload]
  (let [header (when (map? payload) (or (get payload "Authorization") (get payload "authorization")))]
    (when (string? header)
      (when-not (str/starts-with? header "Bearer ")
        (throw (ex-info "connection_init's Authorization payload is not a well-formed \"Bearer <jwt>\" credential" {})))
      (when-not (:identity-provider engine)
        (throw (ex-info "this deployment has no identity_provider configured - no bearer JWT can ever verify" {})))
      (try
        (let [role (access/role-for-jwt (:ds engine) (:identity-provider engine) (subs header 7))]
          {:role role :valid-until (:valid-until role)})
        (catch clojure.lang.ExceptionInfo e
          (throw (ex-info (nth (rest/core-error e) 2) {})))))))

(defn- live-caller
  "The connection's caller as it stands now: the Role (nil for anonymous),
  or `{:error response}`."
  [engine state]
  (let [c @(:caller state)]
    (if (= :anonymous c)
      nil
      (if-let [role (and c (access/role (:ds engine) c))]
        (if (= :active (:status role))
          role
          {:error {"data" nil "errors" [{"message" "this Role is not active"
                                         "locations" [{"line" 0 "column" 0}]
                                         "extensions" {"code" "role_not_active"}}]}})
        {:error {"data" nil "errors" [{"message" "websocket connection is not initialised"
                                       "locations" [{"line" 0 "column" 0}]
                                       "extensions" {"code" "unauthenticated"}}]}}))))

(def ^:private message-types
  ["connection_init" "start" "subscribe" "stop" "complete" "connection_terminate" "ping" "pong"])

(defn- client-message
  "A client message as async-graphql's `ClientMessage` reads it, or
  `{:error serde's message}`."
  [^String text]
  (try
    (let [{m :value} (body/parse text)
          describe #(cond (string? %) (str "string " (json/write-ordered %)) (map? %) "map" (sequential? %) "sequence"
                          (boolean? %) (str "boolean `" % "`") (number? %) (str "integer `" % "`") :else "null")]
      (cond
        (not (map? m)) {:error (str "invalid type: " (describe m) ", expected internally tagged enum ClientMessage")}
        (not (contains? m "type")) {:error "missing field `type`"}
        (not (some #{(get m "type")} message-types))
        {:error (str "unknown variant `" (get m "type") "`, expected one of "
                     (str/join ", " (map #(str "`" % "`") message-types)))}
        (and (#{"start" "subscribe" "stop" "complete"} (get m "type")) (not (string? (get m "id"))))
        {:error (if (contains? m "id") (str "invalid type: " (describe (get m "id")) ", expected a string") "missing field `id`")}
        (and (#{"start" "subscribe"} (get m "type")) (not (contains? m "payload")))
        {:error "missing field `payload`"}
        :else m))
    (catch clojure.lang.ExceptionInfo e
      {:error (if-let [{:keys [message line col]} (::body/syntax-at (ex-data e))]
                (str message " at line " line " column " col)
                (.getMessage e))})))

(defn- next-message [state id payload]
  (if (= "graphql-ws" (:protocol state))
    {"type" "data" "id" id "payload" payload}
    {"type" "next" "id" id "payload" payload}))

(defn- start! [engine state ch id {:strs [query variables operationName]}]
  (let [caller (live-caller engine state)
        done (fn []
               (when (contains? @(:streams state) id)
                 (swap! (:streams state) dissoc id)
                 (send-json! ch {"type" "complete" "id" id})))]
    (swap! (:streams state) assoc id (fn []))
    (if (:error caller)
      (do (send-json! ch (next-message state id (:error caller))) (done))
      (try
        (let [cancel (g/execute-stream engine caller {:slots (:slots state)}
                                       {:query query :variables variables :operation-name operationName}
                                       (fn [response] (when (contains? @(:streams state) id)
                                                        (send-json! ch (next-message state id response))))
                                       done)]
          (when (contains? @(:streams state) id) (swap! (:streams state) assoc id cancel)))
        (catch Exception e
          (log/error e "skilj: a GraphQL operation over a websocket failed")
          (send-json! ch (next-message state id {"data" nil "errors" [{"message" "an internal error occurred"}]}))
          (done))))))

(defn- receive! [engine state ch text]
  (reset! (:last-received state) (System/currentTimeMillis))
  (let [max-bytes (:max-request-body-bytes (limits/of engine))]
    (if (body/utf8-exceeds? text max-bytes)
      (close! state ch 1009 (str "message exceeds " max-bytes " bytes"))
      (let [m (client-message text)
            legacy? (= "graphql-ws" (:protocol state))]
        (if-let [error (:error m)]
          (close! state ch 1002 error)
          (case (get m "type")
            "connection_init"
            (if-not (compare-and-set! (:init state) :none :pending)
              (if legacy?
                (do (send-json! ch {"type" "connection_error" "payload" {"message" "Too many initialisation requests."}})
                    (close! state ch 1000 ""))
                (close! state ch 4429 "Too many initialisation requests."))
              (try
                (let [{:keys [role valid-until]} (init-caller engine (get m "payload"))]
                  (reset! (:caller state) (if role (:id role) :anonymous))
                  (reset! (:init state) :done)
                  (send-json! ch {"type" "connection_ack"})
                  (when role (watch-role! engine state ch (:id role) valid-until)))
                (catch clojure.lang.ExceptionInfo e
                  (if legacy?
                    (do (send-json! ch {"type" "connection_error" "payload" {"message" (.getMessage e)}})
                        (close! state ch 1000 ""))
                    (close! state ch 1002 (.getMessage e))))))

            ("start" "subscribe")
            (if-not (= :done @(:init state))
              (close! state ch 1011 "The handshake is not completed.")
              (let [p (get m "payload")]
                (if (and (map? p) (string? (get p "query")))
                  (start! engine state ch (get m "id") p)
                  (close! state ch 1002 (if (map? p) "missing field `query`"
                                            "invalid type: expected struct Request")))))

            ("stop" "complete")
            (when-let [cancel (get @(:streams state) (get m "id"))]
              (swap! (:streams state) dissoc (get m "id"))
              (cancel)
              (send-json! ch {"type" "complete" "id" (get m "id")}))

            "connection_terminate" (close! state ch 1000 "")
            ;; skilj answers every ping with a pong without payload.
            "ping" (send-json! ch {"type" "pong"})
            "pong" nil))))))

(defn handler
  "Answers a WebSocket upgrade of `GET /graphql` (an http-kit request), or
  400 when it offers none of skilj's subprotocols."
  [engine request]
  (let [protocol (protocol-of request)
        accept (hk/websocket-handshake-check request)
        ^AsyncChannel ch (:async-channel request)]
    (if-not (and protocol accept ch (:websocket? request))
      {:status 400 :headers {} :body ""}
      (let [{:keys [websocket-init-timeout websocket-ping-interval]} (limits/of engine)
            state {:protocol protocol :init (atom :none) :caller (atom nil) :streams (atom {}) :slots (atom 0)
                   :timers (atom []) :closing (atom false) :last-received (atom (System/currentTimeMillis))}]
        (hk/on-close ch (fn [_] (cancel-all! state)))
        (hk/on-receive ch (fn [msg] (if (string? msg)
                                      (receive! engine state ch msg)
                                      (close! state ch 1003 "binary messages aren't GraphQL"))))
        (.setPongHandler ch (fn [_] (reset! (:last-received state) (System/currentTimeMillis))))
        (.sendHandshake ch {"Upgrade" "websocket" "Connection" "Upgrade" "Sec-WebSocket-Accept" accept
                            "Sec-WebSocket-Protocol" protocol})
        (schedule! state (.toMillis ^java.time.Duration websocket-init-timeout)
                   #(when (= :none @(:init state))
                      (close! state ch 4408 "connection initialisation timeout")))
        (when-let [^java.time.Duration interval websocket-ping-interval]
          (let [ping-ms (max 1 (.toMillis interval))]
            (every! state ping-ms
                    #(if (> (- (System/currentTimeMillis) @(:last-received state)) (* 2 ping-ms))
                       (do (cancel-all! state) (hk/close ch))
                       (.send ch (Frame$PingFrame. (byte-array 0)) false)))))
        {:body ch}))))
