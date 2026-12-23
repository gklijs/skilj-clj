(ns interop.graphql-ws
  "A GraphQL-over-WebSocket client for the conformance harness: runs a
  scenario of steps against a server and records what it answers."
  (:require [clojure.string :as str]
            [skilj.json :as json])
  (:import (java.net URI)
           (java.net.http HttpClient WebSocket WebSocket$Listener)
           (java.time Duration)
           (java.util.concurrent CompletionException LinkedBlockingQueue TimeUnit)))

(defn connect
  "Opens a WebSocket to `url` offering `protocol`; `{:ws .. :inbox queue}`,
  the inbox getting each text message and `[:close code reason]`; or
  `{:refused message}`."
  [url protocol]
  (let [inbox (LinkedBlockingQueue.)
        buffer (StringBuilder.)
        listener (reify WebSocket$Listener
                   (onOpen [_ ws] (.request ws 1))
                   (onText [_ ws data last?]
                     (.append buffer data)
                     (when last?
                       (.put inbox (str buffer))
                       (.setLength buffer 0))
                     (.request ws 1)
                     nil)
                   (onClose [_ _ code reason] (.put inbox [:close code reason]) nil)
                   (onError [_ _ t] (.put inbox [:error (str (class t))])))]
    (try
      {:ws (.join (.buildAsync (cond-> (.newWebSocketBuilder (HttpClient/newHttpClient))
                                 protocol (.subprotocols protocol (into-array String [])))
                               (URI/create url) listener))
       :inbox inbox}
      (catch CompletionException e {:refused (str (class (.getCause e)))}))))

(defn- take! [^LinkedBlockingQueue inbox ms]
  (when-let [m (.poll inbox (long ms) TimeUnit/MILLISECONDS)]
    (if (string? m) (json/read-str m) m)))

(defn run
  "Runs `steps` against the server at `url` (ws://...): `[:open protocol]`,
  `[:send message]` (a map, or a raw string), `[:recv n]` (waits for n
  messages, at most 12 s each), `[:quiet ms]` (records anything arriving
  meanwhile), `[:do f]` (calls f, e.g. to write an event), `[:close]`.
  Returns the transcript."
  [url steps]
  (let [conn (atom nil) transcript (atom [])]
    (doseq [[op arg] steps]
      (case op
        :open (let [c (connect url arg)]
                (reset! conn c)
                (when (:refused c) (swap! transcript conj [:refused])))
        :send (when-let [^WebSocket ws (:ws @conn)]
                (.join (.sendText ws (if (string? arg) arg (json/write-str arg)) true)))
        :recv (when (:inbox @conn)
                (dotimes [_ arg]
                  (swap! transcript conj (or (take! (:inbox @conn) 12000) [:timeout]))))
        :quiet (when (:inbox @conn)
                 (Thread/sleep (long arg))
                 (loop []
                   (when-let [m (take! (:inbox @conn) 0)]
                     (swap! transcript conj m)
                     (recur))))
        :do (arg)
        :close (when-let [^WebSocket ws (:ws @conn)]
                 (try (.join (.sendClose ws WebSocket/NORMAL_CLOSURE "")) (catch Exception _ nil))
                 (.abort ws))))
    (when-let [^WebSocket ws (:ws @conn)] (.abort ws))
    @transcript))
