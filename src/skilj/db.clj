(ns skilj.db
  "Connections and small SQL helpers."
  (:require [clojure.string :as str]
            [next.jdbc :as jdbc]
            [next.jdbc.result-set :as rs])
  (:import (com.zaxxer.hikari HikariConfig HikariDataSource)
           (java.net URI URLDecoder)
           (java.nio.charset StandardCharsets)
           (java.sql Connection Statement Timestamp)
           (javax.sql DataSource)))

(defn- decode [s] (when s (URLDecoder/decode ^String s StandardCharsets/UTF_8)))

(defn parse-url
  "A `postgres://user:pass@host:port/db?...` URL (what skilj's DATABASE_URL
  holds) as `{:jdbc-url .. :username .. :password ..}`. A `jdbc:` URL is
  passed through."
  [^String url]
  (if (str/starts-with? url "jdbc:")
    {:jdbc-url url}
    (let [uri (URI. url)
          [user pass] (some-> (.getRawUserInfo uri) (str/split #":" 2))]
      (cond-> {:jdbc-url (str "jdbc:postgresql://" (.getHost uri)
                              (when (pos? (.getPort uri)) (str ":" (.getPort uri)))
                              (.getRawPath uri)
                              (when-let [q (.getRawQuery uri)] (str "?" q)))}
        user (assoc :username (decode user))
        pass (assoc :password (decode pass))))))

(defn datasource
  "A pooled DataSource from a URL string, a map with `:jdbc-url`/`:username`/
  `:password`/`:maximum-pool-size`, or an existing DataSource (returned as is).
  With `:read-only? true` every connection starts with
  `default_transaction_read_only` on, as skilj's `connect_read_only`: Postgres
  then refuses every write and DDL statement on it."
  (^DataSource [spec] (datasource spec {}))
  (^DataSource [spec {:keys [read-only?]}]
   (if (instance? DataSource spec)
     spec
     (let [{:keys [jdbc-url username password maximum-pool-size]}
           (if (string? spec) (parse-url spec) spec)
           config (doto (HikariConfig.)
                    (.setJdbcUrl jdbc-url)
                    (.setMaximumPoolSize (or maximum-pool-size 10))
                    (.setPoolName (if read-only? "skilj-read-only" "skilj")))]
       (when username (.setUsername config username))
       (when password (.setPassword config password))
       ;; A session setting, so a URL's own `options` can't displace it.
       (when read-only? (.setConnectionInitSql config "SET default_transaction_read_only = on"))
       (HikariDataSource. config)))))

(defn close-datasource [ds]
  (when (instance? HikariDataSource ds) (.close ^HikariDataSource ds)))

(def ^:private opts {:builder-fn rs/as-unqualified-lower-maps})

(defn query
  "Rows as maps with unqualified lower-case keyword keys."
  [connectable sql-params]
  (jdbc/execute! connectable sql-params opts))

(defn query-one [connectable sql-params]
  (jdbc/execute-one! connectable sql-params opts))

(defn execute! [connectable sql-params]
  (jdbc/execute! connectable sql-params))

(defn execute-script!
  "Runs `sql`, which may hold many statements, in one round trip."
  [^Connection conn ^String sql]
  (with-open [^Statement st (.createStatement conn)]
    (.execute st sql)))

(defn valid-context-name?
  "skilj's rule for a bounded context name: 1 to 40 characters, a lowercase
  ASCII letter first, then lowercase letters, digits and underscores."
  [name]
  (boolean (and (string? name) (re-matches #"[a-z][a-z0-9_]{0,39}" name))))

(defn schema-ident
  "The quoted Postgres schema holding a bounded context's data: `\"bc_<name>\"`."
  [context-name]
  (str "\"bc_" (str/replace context-name "\"" "\"\"") "\""))

(defn ->instant [v]
  (cond
    (nil? v) nil
    (instance? Timestamp v) (.toInstant ^Timestamp v)
    (instance? java.time.OffsetDateTime v) (.toInstant ^java.time.OffsetDateTime v)
    :else v))

(defn server-major
  "The PostgreSQL server's major version."
  [connectable]
  (quot (:v (query-one connectable ["SELECT current_setting('server_version_num')::int AS v"]))
        10000))

(defn notify-registration-changed!
  "What skilj sends after a registration change, so every instance - Rust or
  Clojure - rebuilds what it derives from the registrations."
  [connectable]
  (execute! connectable ["SELECT pg_notify('skilj_registration_changed', '')"]))
