-- A bounded context's schema exactly as skilj (Rust) provisions it, captured with
-- pg_dump from PostgreSQL 17. @CONTEXT@ is replaced by the bounded context's name.
-- Regenerate with scripts/capture-bounded-context-ddl.sh when skilj's shape changes.
--
--

--
-- Name: bc_@CONTEXT@; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA bc_@CONTEXT@;

--
-- Name: bump_registrations_generation(); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.bump_registrations_generation() RETURNS trigger
    LANGUAGE plpgsql
    AS $$ BEGIN
                    UPDATE "bc_@CONTEXT@".registrations_generation SET generation = generation + 1;
                    RETURN NULL;
                END $$;

--
-- Name: change_event_tag(); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.change_event_tag() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
    DECLARE new_id BIGINT;
    BEGIN
        IF TG_OP = 'DELETE' THEN
            DELETE FROM "bc_@CONTEXT@".event_tag_refs WHERE tag_id = OLD.tag_id
                AND event_type_name = OLD.event_type_name AND sequence = OLD.sequence;
            RETURN OLD;
        END IF;
        INSERT INTO "bc_@CONTEXT@".event_tag_values(tag_key, tag_value)
            VALUES (NEW.tag_key, NEW.tag_value) ON CONFLICT (tag_key, tag_value) DO NOTHING;
        new_id := "bc_@CONTEXT@".event_tag_id(NEW.tag_key, NEW.tag_value);
        UPDATE "bc_@CONTEXT@".event_tag_refs SET tag_id = new_id,
            event_type_name = NEW.event_type_name, sequence = NEW.sequence
            WHERE tag_id = OLD.tag_id AND event_type_name = OLD.event_type_name AND sequence = OLD.sequence;
        NEW.tag_id := new_id;
        RETURN NEW;
    END $$;

--
-- Name: event_tag_id(text, text); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.event_tag_id(text, text) RETURNS bigint
    LANGUAGE sql STABLE
    AS $_$
        SELECT id FROM "bc_@CONTEXT@".event_tag_values WHERE tag_key = $1 AND tag_value = $2
        UNION ALL
        SELECT id FROM "bc_@CONTEXT@".event_tag_values WHERE tag_key = $1 AND tag_value IS NULL AND $2 IS NULL
    $_$;

--
-- Name: extract_plain_tags(jsonb, text); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.extract_plain_tags(tag_mappings jsonb, payload_text text) RETURNS jsonb
    LANGUAGE plpgsql IMMUTABLE
    SET extra_float_digits TO '1'
    AS $_$
         -- scoping_tags v1, scoping_tags v2, scoping_tags v3
         DECLARE
             payload_json JSON;
             mapping JSONB;
             m_key TEXT;
             m_field TEXT;
             dot_pos INT;
             field_val JSON;
             elem JSON;
             elem_type TEXT;
             is_nonempty_arr BOOLEAN;
             elem_idx INT;
             elem_count INT;
             raw_num TEXT;
             num_val NUMERIC;
             f_val DOUBLE PRECISION;
             ftext TEXT;
             sign_str TEXT;
             e_pos INT;
             dot_f INT;
             mant_str TEXT;
             f_abs DOUBLE PRECISION;
             bits BYTEA;
             b_exp INT;
             b_man BIGINT;
             e2 INT;
             pw NUMERIC;
             pb NUMERIC;
             pn INT;
             all_digits TEXT;
             point INT;
             prec INT;
             lo_n NUMERIC;
             hi_n NUMERIC;
             lo_ok BOOLEAN;
             hi_ok BOOLEAN;
             hi_txt TEXT;
             half_cmp INT;
             int_part TEXT;
             frac_part TEXT;
             lz INT;
             l_len INT;
             kk INT;
             k INT;
             mag INT;
             no_sign TEXT;
             mant_only TEXT;
             exp_part INT;
             scalar_text TEXT;
             result JSONB := '[]'::jsonb;
             seen JSONB := '{}'::jsonb;
             dedup_key TEXT;
         BEGIN
             IF tag_mappings IS NULL OR jsonb_typeof(tag_mappings) <> 'array' OR jsonb_array_length(tag_mappings) = 0 THEN
                 RETURN '[]'::jsonb;
             END IF;
             IF NOT EXISTS (
                 SELECT 1 FROM jsonb_array_elements(tag_mappings) m
                  WHERE COALESCE(m->'blind', 'false'::jsonb) <> 'true'::jsonb
             ) THEN
                 RETURN '[]'::jsonb;
             END IF;
             IF payload_text IS NULL THEN
                 RETURN '[]'::jsonb;
             END IF;
             BEGIN
                 payload_json := payload_text::json;

                 FOR mapping IN SELECT value FROM jsonb_array_elements(tag_mappings)
             LOOP
                 IF COALESCE(mapping->'blind', 'false'::jsonb) = 'true'::jsonb THEN
                     CONTINUE;
                 END IF;
                 m_key := mapping->>'key';
                 m_field := mapping->>'field';
                 IF m_key IS NULL OR m_field IS NULL THEN
                     CONTINUE;
                 END IF;

                 IF json_typeof(payload_json) <> 'object' THEN
                     field_val := NULL;
                 ELSE
                     dot_pos := strpos(m_field, '.');
                     IF dot_pos = 0 THEN
                         field_val := payload_json -> m_field;
                     ELSE
                         field_val := payload_json -> substr(m_field, 1, dot_pos - 1);
                         IF json_typeof(field_val) = 'object' THEN
                             field_val := field_val -> substr(m_field, dot_pos + 1);
                         ELSE
                             field_val := NULL;
                         END IF;
                     END IF;
                 END IF;

                 is_nonempty_arr := COALESCE(json_typeof(field_val) = 'array' AND json_array_length(field_val) > 0, false);
                 IF is_nonempty_arr THEN
                     elem_count := json_array_length(field_val);
                 ELSE
                     elem_count := 1;
                 END IF;

                 FOR elem_idx IN 0 .. elem_count - 1
                 LOOP
                     IF is_nonempty_arr THEN
                         elem := field_val -> elem_idx;
                     ELSE
                         elem := field_val;
                     END IF;
                     elem_type := json_typeof(elem);
                     IF is_nonempty_arr AND (elem_type IS NULL OR elem_type NOT IN ('string', 'number', 'boolean')) THEN
                         CONTINUE;
                     END IF;

                     scalar_text := NULL;
                     IF elem_type = 'string' THEN
                         BEGIN
                             scalar_text := (elem::jsonb) #>> '{}';
                         EXCEPTION WHEN others THEN
                             RETURN '[]'::jsonb;
                         END;
                     ELSIF elem_type = 'boolean' THEN
                         scalar_text := elem::text;
                     ELSIF elem_type = 'number' THEN
                         raw_num := btrim(elem::text);
                         IF raw_num ~ '^-?[0-9]+$' THEN
                             IF raw_num = '-0' THEN
                                 scalar_text := '-0.0';
                             ELSIF length(raw_num) <= 21 THEN
                                 num_val := raw_num::numeric;
                                 IF (raw_num NOT LIKE '-%' AND num_val <= 18446744073709551615::numeric)
                                    OR (raw_num LIKE '-%' AND num_val >= -9223372036854775808::numeric) THEN
                                     scalar_text := raw_num;
                                 END IF;
                             END IF;
                         END IF;
                         IF scalar_text IS NULL THEN
                             IF raw_num NOT LIKE '-%' THEN
                                 sign_str := '';
                                 no_sign := raw_num;
                             ELSE
                                 sign_str := '-';
                                 no_sign := substr(raw_num, 2);
                             END IF;
                             BEGIN
                                 f_val := raw_num::double precision;
                             EXCEPTION WHEN numeric_value_out_of_range THEN
                                 e_pos := strpos(lower(no_sign), 'e');
                                 IF e_pos > 0 THEN
                                     mant_only := substr(no_sign, 1, e_pos - 1);
                                     BEGIN
                                         exp_part := substr(no_sign, e_pos + 1)::int;
                                     EXCEPTION WHEN others THEN
                                         IF substr(no_sign, e_pos + 1) LIKE '-%' THEN
                                             exp_part := -100000;
                                         ELSE
                                             exp_part := 100000;
                                         END IF;
                                     END;
                                 ELSE
                                     mant_only := no_sign;
                                     exp_part := 0;
                                 END IF;
                                 dot_f := strpos(mant_only, '.');
                                 IF dot_f > 0 THEN
                                     int_part := substr(mant_only, 1, dot_f - 1);
                                     frac_part := substr(mant_only, dot_f + 1);
                                 ELSE
                                     int_part := mant_only;
                                     frac_part := '';
                                 END IF;
                                 IF int_part ~ '^0*$' AND frac_part ~ '^0*$' THEN
                                     scalar_text := sign_str || '0.0';
                                 ELSIF int_part ~ '^0*$' THEN
                                     lz := length(frac_part) - length(ltrim(frac_part, '0'));
                                     mag := -lz - 1 + exp_part;
                                     IF mag < -10 THEN
                                         scalar_text := sign_str || '0.0';
                                     ELSE
                                         RETURN '[]'::jsonb;
                                     END IF;
                                 ELSE
                                     mag := length(ltrim(int_part, '0')) - 1 + exp_part;
                                     IF mag < -10 THEN
                                         scalar_text := sign_str || '0.0';
                                     ELSE
                                         RETURN '[]'::jsonb;
                                     END IF;
                                 END IF;
                                 f_val := NULL;
                             END;
                             IF scalar_text IS NULL THEN
                                 ftext := f_val::text;
                                 IF ftext = '0' THEN
                                     scalar_text := '0.0';
                                 ELSIF ftext = '-0' THEN
                                     scalar_text := '-0.0';
                                 ELSIF ftext IN ('Infinity', '-Infinity', 'NaN') THEN
                                     RETURN '[]'::jsonb;
                                 ELSE
                                     -- The fewest digits that read back as f_val, closest
                                     -- to it, the even one on a tie (the derive_tags number
                                     -- rule). Not f_val::text: PostgreSQL's float output can
                                     -- give a longer form (2e23 prints 1.9999999999999998e+23).
                                     -- The exact value is read from the bits: mantissa times a
                                     -- power of two, as an integer times a power of ten.
                                     sign_str := CASE WHEN f_val < 0 THEN '-' ELSE '' END;
                                     f_abs := abs(f_val);
                                     bits := float8send(f_abs);
                                     b_exp := ((get_byte(bits, 0) & 127) << 4) | (get_byte(bits, 1) >> 4);
                                     b_man := ((get_byte(bits, 1) & 15)::bigint << 48)
                                         | (get_byte(bits, 2)::bigint << 40) | (get_byte(bits, 3)::bigint << 32)
                                         | (get_byte(bits, 4)::bigint << 24) | (get_byte(bits, 5)::bigint << 16)
                                         | (get_byte(bits, 6)::bigint << 8) | get_byte(bits, 7)::bigint;
                                     IF b_exp = 0 THEN
                                         e2 := -1074;
                                     ELSE
                                         b_man := b_man + 4503599627370496;
                                         e2 := b_exp - 1075;
                                     END IF;
                                     -- m * 2^e2 = m * 2^e2 (e2 >= 0), or m * 5^-e2 * 10^e2.
                                     pw := 1;
                                     pb := CASE WHEN e2 >= 0 THEN 2 ELSE 5 END;
                                     pn := abs(e2);
                                     WHILE pn > 0 LOOP
                                         IF pn % 2 = 1 THEN pw := pw * pb; END IF;
                                         pb := pb * pb;
                                         pn := pn / 2;
                                     END LOOP;
                                     all_digits := trunc(b_man::numeric * pw)::text;
                                     point := length(all_digits) + CASE WHEN e2 >= 0 THEN 0 ELSE e2 END;
                                     all_digits := rtrim(all_digits, '0');
                                     mant_str := all_digits;
                                     kk := point;
                                     FOR prec IN 1 .. length(all_digits) - 1 LOOP
                                         lo_n := substr(all_digits, 1, prec)::numeric;
                                         hi_n := lo_n + 1;
                                         BEGIN
                                             lo_ok := (lo_n::text || 'e' || (point - prec))::double precision = f_abs;
                                         EXCEPTION WHEN numeric_value_out_of_range THEN
                                             lo_ok := false;
                                         END;
                                         BEGIN
                                             hi_ok := (hi_n::text || 'e' || (point - prec))::double precision = f_abs;
                                         EXCEPTION WHEN numeric_value_out_of_range THEN
                                             hi_ok := false;
                                         END;
                                         IF lo_ok AND hi_ok THEN
                                             half_cmp := sign(('0.' || substr(all_digits, prec + 1))::numeric - 0.5);
                                             IF half_cmp < 0 OR (half_cmp = 0 AND lo_n % 2 = 0) THEN
                                                 hi_ok := false;
                                             ELSE
                                                 lo_ok := false;
                                             END IF;
                                         END IF;
                                         IF lo_ok THEN
                                             mant_str := rtrim(lo_n::text, '0');
                                             kk := point;
                                             EXIT;
                                         ELSIF hi_ok THEN
                                             hi_txt := hi_n::text;
                                             mant_str := rtrim(hi_txt, '0');
                                             kk := point + CASE WHEN length(hi_txt) > prec THEN 1 ELSE 0 END;
                                             EXIT;
                                         END IF;
                                     END LOOP;
                                     l_len := length(mant_str);
                                     k := kk - l_len;
                                     IF 0 <= k AND kk <= 16 THEN
                                         scalar_text := sign_str || mant_str || repeat('0', kk - l_len) || '.0';
                                     ELSIF 0 < kk AND kk <= 16 THEN
                                         scalar_text := sign_str || substr(mant_str, 1, kk) || '.' || substr(mant_str, kk + 1);
                                     ELSIF -5 < kk AND kk <= 0 THEN
                                         scalar_text := sign_str || '0.' || repeat('0', -kk) || mant_str;
                                     ELSIF l_len = 1 THEN
                                         scalar_text := sign_str || mant_str || CASE WHEN kk - 1 >= 0 THEN 'e+' ELSE 'e' END || (kk - 1)::text;
                                     ELSE
                                         scalar_text := sign_str || substr(mant_str, 1, 1) || '.' || substr(mant_str, 2) || CASE WHEN kk - 1 >= 0 THEN 'e+' ELSE 'e' END || (kk - 1)::text;
                                     END IF;
                                 END IF;
                             END IF;
                         END IF;
                     END IF;

                     dedup_key := jsonb_build_array(m_key, scalar_text)::text;
                     IF NOT (seen ? dedup_key) THEN
                         seen := seen || jsonb_build_object(dedup_key, true);
                         result := result || jsonb_build_array(jsonb_build_object('key', m_key, 'value', scalar_text));
                     END IF;
                 END LOOP;
             END LOOP;
             EXCEPTION WHEN others THEN
                 RETURN '[]'::jsonb;
             END;
             RETURN result;
         END;
         $_$;

--
-- Name: index_event_tags(); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.index_event_tags() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
    BEGIN
        INSERT INTO "bc_@CONTEXT@".event_tag_values(tag_key, tag_value)
            SELECT k, v FROM (
                SELECT DISTINCT t->>'key' k, t->>'value' v
                FROM new_events n, jsonb_array_elements(n.tags) t
            ) incoming
            WHERE CASE WHEN v IS NULL THEN (
                SELECT d.id FROM "bc_@CONTEXT@".event_tag_values d WHERE d.tag_key=k AND d.tag_value IS NULL
            ) ELSE (
                SELECT d.id FROM "bc_@CONTEXT@".event_tag_values d WHERE d.tag_key=k AND d.tag_value=v
            ) END IS NULL
            ORDER BY k, v NULLS FIRST
            ON CONFLICT (tag_key, tag_value) DO NOTHING;
        -- A separate statement obtains a fresh READ COMMITTED snapshot
        -- after a concurrent dictionary insertion won ON CONFLICT.
        -- tags expanded once (#258): inlined, `incoming` would be joined per
        -- event again, reading every distinct tag of the statement for each.
        INSERT INTO "bc_@CONTEXT@".event_tag_refs
            WITH incoming AS MATERIALIZED (
                SELECT t->>'key' AS k, t->>'value' AS v, n.event_type_name, n.sequence
                FROM new_events n, jsonb_array_elements(n.tags) t
            ), resolved AS MATERIALIZED (
                SELECT k, v, CASE WHEN v IS NULL THEN (
                    SELECT id FROM "bc_@CONTEXT@".event_tag_values d WHERE d.tag_key=k AND d.tag_value IS NULL
                ) ELSE (
                    SELECT id FROM "bc_@CONTEXT@".event_tag_values d WHERE d.tag_key=k AND d.tag_value=v
                ) END AS id FROM (SELECT DISTINCT k, v FROM incoming) tags
            )
            SELECT r.id, i.event_type_name, i.sequence
            FROM incoming i
            JOIN resolved r ON r.k = i.k AND coalesce(r.v, '') = coalesce(i.v, '')
                AND (r.v IS NULL) = (i.v IS NULL);
        RETURN NULL;
    END $$;

--
-- Name: protect_existing_external_sources(); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.protect_existing_external_sources() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
        BEGIN
            IF TG_OP <> 'UPDATE' THEN RETURN NEW; END IF;
            IF (NEW.sensitive_fields <> '[]'::jsonb OR NEW.private_fields <> '[]'::jsonb OR EXISTS (SELECT 1 FROM jsonb_array_elements(NEW.blob_fields) AS f WHERE f->>'subject_key' IS NOT NULL)) AND NOT (OLD.sensitive_fields <> '[]'::jsonb OR OLD.private_fields <> '[]'::jsonb OR EXISTS (SELECT 1 FROM jsonb_array_elements(OLD.blob_fields) AS f WHERE f->>'subject_key' IS NOT NULL)) THEN
                UPDATE "bc_@CONTEXT@".events SET origin_source_content = '[redacted]'
                    WHERE event_type_name = NEW.name AND origin_kind = 'external_triggered'
                      AND origin_source_content IS DISTINCT FROM '[redacted]';
            END IF;
            RETURN NEW;
        END $$;

--
-- Name: protect_external_source(); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.protect_external_source() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
        DECLARE protected boolean;
        BEGIN
            SELECT (et.sensitive_fields <> '[]'::jsonb OR et.private_fields <> '[]'::jsonb OR EXISTS (SELECT 1 FROM jsonb_array_elements(et.blob_fields) AS f WHERE f->>'subject_key' IS NOT NULL)) INTO protected FROM "bc_@CONTEXT@".event_types et
                WHERE et.name = NEW.event_type_name FOR SHARE;
            IF protected THEN NEW.origin_source_content := '[redacted]'; END IF;
            RETURN NEW;
        END $$;

--
-- Name: sync_command_proposal_tags(); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.sync_command_proposal_tags() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
         -- scoping_tags v1, scoping_tags v2, scoping_tags v3
         BEGIN
             IF TG_OP = 'DELETE' THEN
                 DELETE FROM "bc_@CONTEXT@".command_proposal_tags WHERE proposal_id = OLD.id;
                 RETURN OLD;
             END IF;
             IF TG_OP = 'UPDATE' THEN
                 IF NEW.tags IS NOT DISTINCT FROM OLD.tags
                    AND NEW.command_type_name IS NOT DISTINCT FROM OLD.command_type_name
                    AND NEW.status IS NOT DISTINCT FROM OLD.status
                    AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at THEN
                     RETURN NEW;
                 END IF;
                 IF NEW.tags IS NOT DISTINCT FROM OLD.tags
                    AND NEW.command_type_name IS NOT DISTINCT FROM OLD.command_type_name
                    AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at THEN
                     UPDATE "bc_@CONTEXT@".command_proposal_tags
                        SET status = NEW.status
                      WHERE proposal_id = NEW.id
                        AND status IS DISTINCT FROM NEW.status;
                     RETURN NEW;
                 END IF;
                 DELETE FROM "bc_@CONTEXT@".command_proposal_tags WHERE proposal_id = OLD.id;
             END IF;
             INSERT INTO "bc_@CONTEXT@".command_proposal_tags
                 (tag_key, tag_value, command_type_name, status, created_at, proposal_id)
             SELECT DISTINCT t->>'key', t->>'value', NEW.command_type_name, NEW.status, NEW.created_at, NEW.id
               FROM jsonb_array_elements(NEW.tags) AS t
              WHERE jsonb_typeof(t->'value') = 'string'
                AND t->>'key' IS NOT NULL
             ON CONFLICT (tag_key, tag_value, proposal_id) DO NOTHING;
             RETURN NEW;
         END;
         $$;

--
-- Name: sync_parked_delivery_tags(); Type: FUNCTION; Schema: bc_@CONTEXT@; Owner: -
--

CREATE FUNCTION bc_@CONTEXT@.sync_parked_delivery_tags() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
         -- scoping_tags v1, scoping_tags v2, scoping_tags v3
         BEGIN
             IF TG_OP = 'DELETE' THEN
                 DELETE FROM "bc_@CONTEXT@".parked_delivery_tags WHERE delivery_id = OLD.id;
                 RETURN OLD;
             END IF;
             IF TG_OP = 'UPDATE' THEN
                 IF NEW.tags IS NOT DISTINCT FROM OLD.tags
                    AND NEW.kind IS NOT DISTINCT FROM OLD.kind
                    AND NEW.target_bounded_context IS NOT DISTINCT FROM OLD.target_bounded_context
                    AND NEW.target_command_type IS NOT DISTINCT FROM OLD.target_command_type
                    AND NEW.access_token_id IS NOT DISTINCT FROM OLD.access_token_id
                    AND NEW.first_failed_at IS NOT DISTINCT FROM OLD.first_failed_at
                    AND NEW.id IS NOT DISTINCT FROM OLD.id
                    AND (NEW.request_json ? 'payload') IS NOT DISTINCT FROM (OLD.request_json ? 'payload') THEN
                     RETURN NEW;
                 END IF;
                 DELETE FROM "bc_@CONTEXT@".parked_delivery_tags WHERE delivery_id = OLD.id;
             END IF;
             IF NEW.kind IN ('external_event', 'command_trigger')
                AND NOT (NEW.request_json ? 'payload') THEN
                 RETURN NEW;
             END IF;
             INSERT INTO "bc_@CONTEXT@".parked_delivery_tags
                 (tag_key, tag_value, kind, target_bounded_context, target_command_type, access_token_id, first_failed_at, delivery_id)
             SELECT DISTINCT t->>'key', t->>'value', NEW.kind, NEW.target_bounded_context,
                             NEW.target_command_type, NEW.access_token_id, NEW.first_failed_at, NEW.id
               FROM jsonb_array_elements(NEW.tags) AS t
              WHERE jsonb_typeof(t->'value') = 'string'
                AND t->>'key' IS NOT NULL
             ON CONFLICT (tag_key, tag_value, delivery_id) DO NOTHING;
             RETURN NEW;
         END;
         $$;

--
-- Name: access_tokens; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.access_tokens (
    id text NOT NULL,
    kind text NOT NULL,
    secret text NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    event_type_name text,
    command_type_name text,
    scope text,
    start_from text DEFAULT 'beginning'::text NOT NULL,
    start_at_sequence bigint,
    start_at_time timestamp with time zone,
    CONSTRAINT access_tokens_check CHECK ((((kind = 'command'::text) AND (command_type_name IS NOT NULL) AND (event_type_name IS NULL)) OR ((kind <> 'command'::text) AND (event_type_name IS NOT NULL) AND (command_type_name IS NULL)))),
    CONSTRAINT access_tokens_kind_check CHECK ((kind = ANY (ARRAY['external_event'::text, 'direct_creation'::text, 'event_read'::text, 'command'::text]))),
    CONSTRAINT access_tokens_start_from_check CHECK ((start_from = ANY (ARRAY['beginning'::text, 'latest'::text, 'at_sequence'::text, 'at_time'::text]))),
    CONSTRAINT access_tokens_status_check CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text])))
);

--
-- Name: blind_tags; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.blind_tags (
    tag_key text NOT NULL,
    normalizer_version bigint NOT NULL,
    key_fingerprint text,
    key_generation bigint DEFAULT 0 NOT NULL,
    erasure jsonb NOT NULL,
    registered_at timestamp with time zone NOT NULL
);

--
-- Name: blob_bytes; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.blob_bytes (
    storage_key text NOT NULL,
    bytes bytea NOT NULL
);
ALTER TABLE ONLY bc_@CONTEXT@.blob_bytes ALTER COLUMN bytes SET STORAGE EXTERNAL;

--
-- Name: blob_pins; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.blob_pins (
    blob_id text NOT NULL,
    holder_kind text NOT NULL,
    holder_id text NOT NULL,
    CONSTRAINT blob_pins_holder_kind_check CHECK ((holder_kind = ANY (ARRAY['parked_delivery'::text, 'command_proposal'::text])))
);

--
-- Name: blob_references; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.blob_references (
    id bigint NOT NULL,
    blob_id text NOT NULL,
    event_sequence bigint,
    command_id bigint,
    field text NOT NULL,
    CONSTRAINT blob_references_check CHECK (((event_sequence IS NULL) <> (command_id IS NULL)))
);

--
-- Name: blob_references_id_seq; Type: SEQUENCE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE SEQUENCE bc_@CONTEXT@.blob_references_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: blob_references_id_seq; Type: SEQUENCE OWNED BY; Schema: bc_@CONTEXT@; Owner: -
--

ALTER SEQUENCE bc_@CONTEXT@.blob_references_id_seq OWNED BY bc_@CONTEXT@.blob_references.id;

--
-- Name: blobs; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.blobs (
    id text NOT NULL,
    sha256 text NOT NULL,
    size bigint NOT NULL,
    media_type text NOT NULL,
    storage_key text NOT NULL,
    state text NOT NULL,
    subject_key text,
    subject_value text,
    created_at timestamp with time zone NOT NULL,
    grace_from timestamp with time zone NOT NULL,
    referenced_at timestamp with time zone,
    deleted_at timestamp with time zone,
    bytes_removed_at timestamp with time zone,
    CONSTRAINT blobs_size_check CHECK ((size >= 0)),
    CONSTRAINT blobs_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'referenced'::text, 'deleted'::text])))
);

--
-- Name: command_approval_policies; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.command_approval_policies (
    command_type_name text NOT NULL,
    approver_role text,
    deadline_seconds bigint,
    allow_self_approval boolean DEFAULT false NOT NULL,
    CONSTRAINT command_approval_policies_deadline_seconds_check CHECK (((deadline_seconds IS NULL) OR ((deadline_seconds > 0) AND (deadline_seconds <= '100000000000'::bigint))))
);

--
-- Name: command_encryption_keys; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.command_encryption_keys (
    command_id bigint NOT NULL,
    encryption_key_id bigint NOT NULL
);

--
-- Name: command_proposal_tags; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.command_proposal_tags (
    tag_key text NOT NULL,
    tag_value text NOT NULL,
    command_type_name text NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    proposal_id text NOT NULL
);

--
-- Name: command_proposals; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.command_proposals (
    id text NOT NULL,
    command_type_name text NOT NULL,
    payload text NOT NULL,
    metadata_version bigint NOT NULL,
    metadata_client_id text NOT NULL,
    metadata_created_at timestamp with time zone NOT NULL,
    metadata_correlation_id text,
    metadata_causation_id text,
    status text NOT NULL,
    idempotency_key text,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone,
    decided_at timestamp with time zone,
    decided_by_role_id text,
    rejection_reason text,
    rejection_kind text,
    command_external_id text,
    tags jsonb DEFAULT '[]'::jsonb NOT NULL,
    CONSTRAINT command_proposals_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approving'::text, 'approved'::text, 'rejected'::text, 'expired'::text, 'forgotten'::text])))
);

--
-- Name: command_types; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.command_types (
    name text NOT NULL,
    schema text NOT NULL,
    schema_version bigint NOT NULL,
    tag_mappings jsonb DEFAULT '[]'::jsonb NOT NULL,
    owner_tag_key text,
    sensitive_fields jsonb DEFAULT '[]'::jsonb NOT NULL,
    private_fields jsonb DEFAULT '[]'::jsonb NOT NULL,
    blob_fields jsonb DEFAULT '[]'::jsonb NOT NULL,
    rest_trigger_allowed boolean NOT NULL,
    registered_by_version bigint
);

--
-- Name: commands; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.commands (
    id bigint NOT NULL,
    external_id text NOT NULL,
    command_type_name text NOT NULL,
    payload text NOT NULL,
    metadata_type text NOT NULL,
    metadata_version bigint NOT NULL,
    metadata_client_id text NOT NULL,
    metadata_created_at timestamp with time zone NOT NULL,
    metadata_correlation_id text,
    metadata_causation_id text,
    consistency_tags jsonb DEFAULT '[]'::jsonb NOT NULL,
    consistency_boundary bigint,
    consistency_query jsonb DEFAULT '[]'::jsonb NOT NULL
);

--
-- Name: commands_id_seq; Type: SEQUENCE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE SEQUENCE bc_@CONTEXT@.commands_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: commands_id_seq; Type: SEQUENCE OWNED BY; Schema: bc_@CONTEXT@; Owner: -
--

ALTER SEQUENCE bc_@CONTEXT@.commands_id_seq OWNED BY bc_@CONTEXT@.commands.id;

--
-- Name: cross_context_route_cursors; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.cross_context_route_cursors (
    route_name text NOT NULL,
    last_dispatched_sequence bigint DEFAULT '-1'::integer NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    retry_attempt_count integer DEFAULT 0 NOT NULL,
    retry_first_failed_at timestamp with time zone,
    retry_next_attempt_at timestamp with time zone
);

--
-- Name: deadline_cursors; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.deadline_cursors (
    cursor_owner text NOT NULL,
    last_dispatched_sequence bigint DEFAULT '-1'::integer NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

--
-- Name: deadlines; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.deadlines (
    id text NOT NULL,
    schedule_name text NOT NULL,
    fire_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone,
    tags jsonb NOT NULL,
    correlation_id text,
    target_bounded_context text NOT NULL,
    target_command_type text NOT NULL,
    payload text NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    resolved_at timestamp with time zone,
    firing_at timestamp with time zone,
    attempt_count integer DEFAULT 0 NOT NULL,
    first_failed_at timestamp with time zone,
    next_attempt_at timestamp with time zone,
    last_error text,
    recurrence_schedule text,
    recurrence_policy text,
    recurrence_start_at timestamp with time zone,
    recurrence_end_at timestamp with time zone,
    recurrence_valid_until timestamp with time zone,
    recurrence_parent_id text,
    recurrence_sequence bigint,
    CONSTRAINT deadlines_recurrence_policy_check CHECK ((recurrence_policy = ANY (ARRAY['skip'::text, 'fire_once'::text, 'fire_all'::text]))),
    CONSTRAINT deadlines_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'firing'::text, 'fired'::text, 'cancelled'::text, 'parked'::text, 'forgotten'::text])))
);

--
-- Name: encryption_keys; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.encryption_keys (
    id bigint NOT NULL,
    subject_key text NOT NULL,
    subject_value text NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    destroyed_at timestamp with time zone,
    wrapped_key bytea,
    wrap_nonce bytea,
    key_provider text,
    master_key_version integer,
    unreadable_since timestamp with time zone,
    CONSTRAINT encryption_keys_status_check CHECK ((status = ANY (ARRAY['active'::text, 'destroyed'::text])))
);

--
-- Name: encryption_keys_id_seq; Type: SEQUENCE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE SEQUENCE bc_@CONTEXT@.encryption_keys_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: encryption_keys_id_seq; Type: SEQUENCE OWNED BY; Schema: bc_@CONTEXT@; Owner: -
--

ALTER SEQUENCE bc_@CONTEXT@.encryption_keys_id_seq OWNED BY bc_@CONTEXT@.encryption_keys.id;

--
-- Name: event_encryption_keys; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.event_encryption_keys (
    event_sequence bigint NOT NULL,
    encryption_key_id bigint NOT NULL
);

--
-- Name: event_tag_refs; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.event_tag_refs (
    tag_id bigint NOT NULL,
    event_type_name text NOT NULL,
    sequence bigint NOT NULL
);

ALTER TABLE ONLY bc_@CONTEXT@.event_tag_refs REPLICA IDENTITY FULL;

--
-- Name: event_tag_values; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.event_tag_values (
    id bigint NOT NULL,
    tag_key text NOT NULL COLLATE pg_catalog."C",
    tag_value text COLLATE pg_catalog."C"
);

--
-- Name: event_tag_values_id_seq; Type: SEQUENCE; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE bc_@CONTEXT@.event_tag_values ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME bc_@CONTEXT@.event_tag_values_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

--
-- Name: event_tags; Type: VIEW; Schema: bc_@CONTEXT@; Owner: -
--

CREATE VIEW bc_@CONTEXT@.event_tags AS
 SELECT v.tag_key,
    v.tag_value,
    r.event_type_name,
    r.sequence,
    r.tag_id
   FROM (bc_@CONTEXT@.event_tag_refs r
     JOIN bc_@CONTEXT@.event_tag_values v ON ((v.id = r.tag_id)));

--
-- Name: event_types; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.event_types (
    name text NOT NULL,
    schema text NOT NULL,
    schema_version bigint NOT NULL,
    tag_mappings jsonb DEFAULT '[]'::jsonb NOT NULL,
    owner_tag_key text,
    sensitive_fields jsonb DEFAULT '[]'::jsonb NOT NULL,
    private_fields jsonb DEFAULT '[]'::jsonb NOT NULL,
    blob_fields jsonb DEFAULT '[]'::jsonb NOT NULL,
    external_creation_allowed boolean NOT NULL,
    direct_creation_allowed boolean NOT NULL,
    system_triggered_allowed boolean NOT NULL,
    system_triggered_schedule text,
    missed_occurrence_policy text,
    schedule_position timestamp with time zone,
    last_fired_at timestamp with time zone,
    event_read_allowed boolean NOT NULL,
    registered_by_version bigint,
    CONSTRAINT event_types_missed_occurrence_policy_check CHECK ((missed_occurrence_policy = ANY (ARRAY['skip'::text, 'fire_once'::text, 'replay_backlog'::text])))
);

--
-- Name: events; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.events (
    sequence bigint NOT NULL,
    event_type_name text NOT NULL,
    payload text NOT NULL,
    metadata_type text NOT NULL,
    metadata_version bigint NOT NULL,
    metadata_client_id text NOT NULL,
    metadata_created_at timestamp with time zone NOT NULL,
    metadata_correlation_id text,
    metadata_causation_id text,
    tags jsonb DEFAULT '[]'::jsonb NOT NULL,
    origin_kind text NOT NULL,
    origin_source_content text,
    origin_source_context text,
    origin_command_id bigint,
    CONSTRAINT events_origin_kind_check CHECK ((origin_kind = ANY (ARRAY['external_triggered'::text, 'directly_created'::text, 'command_triggered'::text, 'system_triggered'::text])))
);

--
-- Name: external_message_cursors; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.external_message_cursors (
    adapter_id text NOT NULL,
    partition_key text NOT NULL,
    last_sequence bigint NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

--
-- Name: external_message_keys; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.external_message_keys (
    adapter_id text NOT NULL,
    message_key text NOT NULL,
    event_sequence bigint NOT NULL,
    created_at timestamp with time zone NOT NULL
);

--
-- Name: idempotency_keys; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.idempotency_keys (
    command_type_name text NOT NULL,
    client_id text NOT NULL,
    idempotency_key text NOT NULL,
    triggered_event_sequences bigint[] NOT NULL,
    created_at timestamp with time zone NOT NULL
);

--
-- Name: parked_deliveries; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.parked_deliveries (
    id text NOT NULL,
    source text NOT NULL,
    kind text NOT NULL,
    identifier text NOT NULL,
    access_token_id text,
    target_bounded_context text,
    target_command_type text,
    request_json jsonb NOT NULL,
    error text NOT NULL,
    attempt_count integer NOT NULL,
    first_failed_at timestamp with time zone NOT NULL,
    last_failed_at timestamp with time zone NOT NULL,
    tags jsonb DEFAULT '[]'::jsonb NOT NULL
);

--
-- Name: parked_delivery_tags; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.parked_delivery_tags (
    tag_key text NOT NULL,
    tag_value text NOT NULL,
    kind text NOT NULL,
    target_bounded_context text,
    target_command_type text,
    access_token_id text,
    first_failed_at timestamp with time zone NOT NULL,
    delivery_id text NOT NULL
);

--
-- Name: private_field_grants; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.private_field_grants (
    id text NOT NULL,
    grantor_role_id text NOT NULL,
    grantee_role_id text NOT NULL,
    event_sequence bigint,
    command_id bigint,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    field text,
    CONSTRAINT private_field_grants_check CHECK (((event_sequence IS NULL) OR (command_id IS NULL))),
    CONSTRAINT private_field_grants_status_check CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text])))
);

--
-- Name: projection_consumed_event_types; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.projection_consumed_event_types (
    projection_name text NOT NULL,
    event_type_name text NOT NULL
);

--
-- Name: projection_partition_progress; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.projection_partition_progress (
    projection_name text NOT NULL,
    partition_index integer NOT NULL,
    caught_up_to bigint DEFAULT '-1'::integer NOT NULL,
    partition_count integer,
    updated_at timestamp with time zone NOT NULL
);

--
-- Name: projection_rebuild_consumed_event_types; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.projection_rebuild_consumed_event_types (
    projection_name text NOT NULL,
    status text NOT NULL,
    event_type_name text NOT NULL
);

--
-- Name: projection_rebuild_state; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.projection_rebuild_state (
    projection_name text NOT NULL,
    status text NOT NULL,
    key text NOT NULL,
    state text NOT NULL,
    owner text,
    as_of_sequence bigint DEFAULT '-1'::integer NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

--
-- Name: projection_rebuilds; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.projection_rebuilds (
    projection_name text NOT NULL,
    schema text NOT NULL,
    schema_version bigint NOT NULL,
    sync boolean NOT NULL,
    caught_up_to bigint,
    status text NOT NULL,
    CONSTRAINT projection_rebuilds_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'building'::text])))
);

--
-- Name: projection_state; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.projection_state (
    projection_name text NOT NULL,
    key text NOT NULL,
    state text NOT NULL,
    owner text,
    as_of_sequence bigint DEFAULT '-1'::integer NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

--
-- Name: projections; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.projections (
    name text NOT NULL,
    schema text NOT NULL,
    schema_version bigint NOT NULL,
    sync boolean NOT NULL,
    caught_up_to bigint,
    requires_capability text,
    owner_tag_key text,
    registered_by_version bigint
);

--
-- Name: read_cursors; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.read_cursors (
    token_id text NOT NULL,
    ack_mode text NOT NULL,
    sequence bigint NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    checked_out_at timestamp with time zone,
    CONSTRAINT read_cursors_ack_mode_check CHECK ((ack_mode = ANY (ARRAY['auto_advance'::text, 'manual_ack'::text])))
);

--
-- Name: registrations_generation; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.registrations_generation (
    id boolean DEFAULT true NOT NULL,
    generation bigint NOT NULL,
    CONSTRAINT registrations_generation_id_check CHECK (id)
);

--
-- Name: secret_grants; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.secret_grants (
    id text NOT NULL,
    name text NOT NULL,
    grantee_role_id text NOT NULL,
    status text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    CONSTRAINT secret_grants_status_check CHECK ((status = ANY (ARRAY['active'::text, 'revoked'::text])))
);

--
-- Name: secret_versions; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.secret_versions (
    id bigint NOT NULL,
    name text NOT NULL,
    version bigint NOT NULL,
    ciphertext text NOT NULL,
    encryption_key_id bigint NOT NULL,
    status text NOT NULL,
    expires_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    rotated_at timestamp with time zone,
    revoked_at timestamp with time zone,
    last_read_at timestamp with time zone,
    last_read_by text,
    CONSTRAINT secret_versions_status_check CHECK ((status = ANY (ARRAY['active'::text, 'rotated'::text, 'revoked'::text])))
);

--
-- Name: secret_versions_id_seq; Type: SEQUENCE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE SEQUENCE bc_@CONTEXT@.secret_versions_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

--
-- Name: secret_versions_id_seq; Type: SEQUENCE OWNED BY; Schema: bc_@CONTEXT@; Owner: -
--

ALTER SEQUENCE bc_@CONTEXT@.secret_versions_id_seq OWNED BY bc_@CONTEXT@.secret_versions.id;

--
-- Name: sequence; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.sequence (
    next_value bigint NOT NULL,
    max_payload_bytes bigint,
    warn_payload_bytes bigint,
    id boolean DEFAULT true NOT NULL,
    CONSTRAINT sequence_id_check CHECK (id),
    CONSTRAINT sequence_max_payload_bytes_check CHECK ((max_payload_bytes >= 0)),
    CONSTRAINT sequence_warn_payload_bytes_check CHECK ((warn_payload_bytes >= 0))
);

--
-- Name: snapshot_partition_progress; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.snapshot_partition_progress (
    snapshot_name text NOT NULL,
    partition_index integer NOT NULL,
    caught_up_to bigint DEFAULT '-1'::integer NOT NULL,
    partition_count integer,
    updated_at timestamp with time zone NOT NULL
);

--
-- Name: snapshot_progress; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.snapshot_progress (
    snapshot_name text NOT NULL,
    caught_up_to bigint NOT NULL
);

--
-- Name: snapshots; Type: TABLE; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TABLE bc_@CONTEXT@.snapshots (
    snapshot_name text NOT NULL,
    tag_key text NOT NULL,
    tag_value text NOT NULL,
    snapshot_version bigint NOT NULL,
    as_of_sequence bigint NOT NULL,
    state jsonb NOT NULL,
    owner text,
    updated_at timestamp with time zone NOT NULL
);

--
-- Name: blob_references id; Type: DEFAULT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.blob_references ALTER COLUMN id SET DEFAULT nextval('bc_@CONTEXT@.blob_references_id_seq'::regclass);

--
-- Name: commands id; Type: DEFAULT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.commands ALTER COLUMN id SET DEFAULT nextval('bc_@CONTEXT@.commands_id_seq'::regclass);

--
-- Name: encryption_keys id; Type: DEFAULT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.encryption_keys ALTER COLUMN id SET DEFAULT nextval('bc_@CONTEXT@.encryption_keys_id_seq'::regclass);

--
-- Name: secret_versions id; Type: DEFAULT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.secret_versions ALTER COLUMN id SET DEFAULT nextval('bc_@CONTEXT@.secret_versions_id_seq'::regclass);

--
-- Name: access_tokens access_tokens_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.access_tokens
    ADD CONSTRAINT access_tokens_pkey PRIMARY KEY (id);

--
-- Name: blind_tags blind_tags_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.blind_tags
    ADD CONSTRAINT blind_tags_pkey PRIMARY KEY (tag_key);

--
-- Name: blob_bytes blob_bytes_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.blob_bytes
    ADD CONSTRAINT blob_bytes_pkey PRIMARY KEY (storage_key);

--
-- Name: blob_pins blob_pins_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.blob_pins
    ADD CONSTRAINT blob_pins_pkey PRIMARY KEY (blob_id, holder_kind, holder_id);

--
-- Name: blob_references blob_references_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.blob_references
    ADD CONSTRAINT blob_references_pkey PRIMARY KEY (id);

--
-- Name: blobs blobs_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.blobs
    ADD CONSTRAINT blobs_pkey PRIMARY KEY (id);

--
-- Name: command_approval_policies command_approval_policies_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_approval_policies
    ADD CONSTRAINT command_approval_policies_pkey PRIMARY KEY (command_type_name);

--
-- Name: command_encryption_keys command_encryption_keys_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_encryption_keys
    ADD CONSTRAINT command_encryption_keys_pkey PRIMARY KEY (command_id, encryption_key_id);

--
-- Name: command_proposal_tags command_proposal_tags_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_proposal_tags
    ADD CONSTRAINT command_proposal_tags_pkey PRIMARY KEY (tag_key, tag_value, proposal_id);

--
-- Name: command_proposals command_proposals_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_proposals
    ADD CONSTRAINT command_proposals_pkey PRIMARY KEY (id);

--
-- Name: command_types command_types_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_types
    ADD CONSTRAINT command_types_pkey PRIMARY KEY (name);

--
-- Name: commands commands_external_id_key; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.commands
    ADD CONSTRAINT commands_external_id_key UNIQUE (external_id);

--
-- Name: commands commands_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.commands
    ADD CONSTRAINT commands_pkey PRIMARY KEY (id);

--
-- Name: cross_context_route_cursors cross_context_route_cursors_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.cross_context_route_cursors
    ADD CONSTRAINT cross_context_route_cursors_pkey PRIMARY KEY (route_name);

--
-- Name: deadline_cursors deadline_cursors_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.deadline_cursors
    ADD CONSTRAINT deadline_cursors_pkey PRIMARY KEY (cursor_owner);

--
-- Name: deadlines deadlines_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.deadlines
    ADD CONSTRAINT deadlines_pkey PRIMARY KEY (id);

--
-- Name: encryption_keys encryption_keys_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.encryption_keys
    ADD CONSTRAINT encryption_keys_pkey PRIMARY KEY (id);

--
-- Name: event_encryption_keys event_encryption_keys_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.event_encryption_keys
    ADD CONSTRAINT event_encryption_keys_pkey PRIMARY KEY (event_sequence, encryption_key_id);

--
-- Name: event_tag_values event_tag_values_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.event_tag_values
    ADD CONSTRAINT event_tag_values_pkey PRIMARY KEY (id);

--
-- Name: event_tag_values event_tag_values_tag_key_tag_value_key; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.event_tag_values
    ADD CONSTRAINT event_tag_values_tag_key_tag_value_key UNIQUE NULLS NOT DISTINCT (tag_key, tag_value);

--
-- Name: event_types event_types_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.event_types
    ADD CONSTRAINT event_types_pkey PRIMARY KEY (name);

--
-- Name: events events_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.events
    ADD CONSTRAINT events_pkey PRIMARY KEY (sequence);

--
-- Name: external_message_cursors external_message_cursors_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.external_message_cursors
    ADD CONSTRAINT external_message_cursors_pkey PRIMARY KEY (adapter_id, partition_key);

--
-- Name: external_message_keys external_message_keys_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.external_message_keys
    ADD CONSTRAINT external_message_keys_pkey PRIMARY KEY (adapter_id, message_key);

--
-- Name: idempotency_keys idempotency_keys_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.idempotency_keys
    ADD CONSTRAINT idempotency_keys_pkey PRIMARY KEY (command_type_name, client_id, idempotency_key);

--
-- Name: parked_deliveries parked_deliveries_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.parked_deliveries
    ADD CONSTRAINT parked_deliveries_pkey PRIMARY KEY (id);

--
-- Name: parked_delivery_tags parked_delivery_tags_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.parked_delivery_tags
    ADD CONSTRAINT parked_delivery_tags_pkey PRIMARY KEY (tag_key, tag_value, delivery_id);

--
-- Name: private_field_grants private_field_grants_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.private_field_grants
    ADD CONSTRAINT private_field_grants_pkey PRIMARY KEY (id);

--
-- Name: projection_consumed_event_types projection_consumed_event_types_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_consumed_event_types
    ADD CONSTRAINT projection_consumed_event_types_pkey PRIMARY KEY (projection_name, event_type_name);

--
-- Name: projection_partition_progress projection_partition_progress_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_partition_progress
    ADD CONSTRAINT projection_partition_progress_pkey PRIMARY KEY (projection_name, partition_index);

--
-- Name: projection_rebuild_consumed_event_types projection_rebuild_consumed_event_types_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_rebuild_consumed_event_types
    ADD CONSTRAINT projection_rebuild_consumed_event_types_pkey PRIMARY KEY (projection_name, status, event_type_name);

--
-- Name: projection_rebuild_state projection_rebuild_state_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_rebuild_state
    ADD CONSTRAINT projection_rebuild_state_pkey PRIMARY KEY (projection_name, status, key);

--
-- Name: projection_rebuilds projection_rebuilds_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_rebuilds
    ADD CONSTRAINT projection_rebuilds_pkey PRIMARY KEY (projection_name, status);

--
-- Name: projection_state projection_state_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_state
    ADD CONSTRAINT projection_state_pkey PRIMARY KEY (projection_name, key);

--
-- Name: projections projections_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projections
    ADD CONSTRAINT projections_pkey PRIMARY KEY (name);

--
-- Name: read_cursors read_cursors_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.read_cursors
    ADD CONSTRAINT read_cursors_pkey PRIMARY KEY (token_id);

--
-- Name: registrations_generation registrations_generation_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.registrations_generation
    ADD CONSTRAINT registrations_generation_pkey PRIMARY KEY (id);

--
-- Name: secret_grants secret_grants_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.secret_grants
    ADD CONSTRAINT secret_grants_pkey PRIMARY KEY (id);

--
-- Name: secret_versions secret_versions_name_version_key; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.secret_versions
    ADD CONSTRAINT secret_versions_name_version_key UNIQUE (name, version);

--
-- Name: secret_versions secret_versions_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.secret_versions
    ADD CONSTRAINT secret_versions_pkey PRIMARY KEY (id);

--
-- Name: sequence sequence_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.sequence
    ADD CONSTRAINT sequence_pkey PRIMARY KEY (id);

--
-- Name: snapshot_partition_progress snapshot_partition_progress_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.snapshot_partition_progress
    ADD CONSTRAINT snapshot_partition_progress_pkey PRIMARY KEY (snapshot_name, partition_index);

--
-- Name: snapshot_progress snapshot_progress_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.snapshot_progress
    ADD CONSTRAINT snapshot_progress_pkey PRIMARY KEY (snapshot_name);

--
-- Name: snapshots snapshots_pkey; Type: CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.snapshots
    ADD CONSTRAINT snapshots_pkey PRIMARY KEY (snapshot_name, tag_key, tag_value);

--
-- Name: blob_references_by_blob; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX blob_references_by_blob ON bc_@CONTEXT@.blob_references USING btree (blob_id, id);

--
-- Name: blobs_by_subject; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX blobs_by_subject ON bc_@CONTEXT@.blobs USING btree (subject_key, subject_value) WHERE (subject_key IS NOT NULL);

--
-- Name: blobs_pending; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX blobs_pending ON bc_@CONTEXT@.blobs USING btree (grace_from) WHERE (state = 'pending'::text);

--
-- Name: blobs_to_remove; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX blobs_to_remove ON bc_@CONTEXT@.blobs USING btree (id) WHERE ((state = 'deleted'::text) AND (bytes_removed_at IS NULL));

--
-- Name: command_proposal_tags_by_proposal; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX command_proposal_tags_by_proposal ON bc_@CONTEXT@.command_proposal_tags USING btree (proposal_id);

--
-- Name: command_proposal_tags_by_type_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX command_proposal_tags_by_type_order ON bc_@CONTEXT@.command_proposal_tags USING btree (tag_key, tag_value, command_type_name, created_at, proposal_id);

--
-- Name: command_proposal_tags_by_type_status_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX command_proposal_tags_by_type_status_order ON bc_@CONTEXT@.command_proposal_tags USING btree (tag_key, tag_value, command_type_name, status, created_at, proposal_id);

--
-- Name: command_proposals_by_status; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX command_proposals_by_status ON bc_@CONTEXT@.command_proposals USING btree (status, created_at);

--
-- Name: command_proposals_by_type_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX command_proposals_by_type_order ON bc_@CONTEXT@.command_proposals USING btree (command_type_name, created_at, id);

--
-- Name: command_proposals_by_type_status_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX command_proposals_by_type_status_order ON bc_@CONTEXT@.command_proposals USING btree (command_type_name, status, created_at, id);

--
-- Name: command_proposals_open_idempotency; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE UNIQUE INDEX command_proposals_open_idempotency ON bc_@CONTEXT@.command_proposals USING btree (command_type_name, metadata_client_id, idempotency_key) WHERE ((status = ANY (ARRAY['pending'::text, 'approving'::text])) AND (idempotency_key IS NOT NULL));

--
-- Name: command_proposals_page_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX command_proposals_page_order ON bc_@CONTEXT@.command_proposals USING btree (created_at, id);

--
-- Name: commands_by_correlation_id; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX commands_by_correlation_id ON bc_@CONTEXT@.commands USING btree (metadata_correlation_id) WHERE (metadata_correlation_id IS NOT NULL);

--
-- Name: commands_by_created_at; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX commands_by_created_at ON bc_@CONTEXT@.commands USING btree (metadata_created_at);

--
-- Name: deadlines_claimable; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX deadlines_claimable ON bc_@CONTEXT@.deadlines USING btree (fire_at) WHERE (status = ANY (ARRAY['pending'::text, 'firing'::text]));

--
-- Name: deadlines_tags_gin; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX deadlines_tags_gin ON bc_@CONTEXT@.deadlines USING gin (tags);

--
-- Name: encryption_keys_by_subject; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX encryption_keys_by_subject ON bc_@CONTEXT@.encryption_keys USING btree (subject_key, subject_value);

--
-- Name: encryption_keys_master_key; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX encryption_keys_master_key ON bc_@CONTEXT@.encryption_keys USING btree (key_provider, master_key_version, id) WHERE (status = 'active'::text);

--
-- Name: encryption_keys_unique_active; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE UNIQUE INDEX encryption_keys_unique_active ON bc_@CONTEXT@.encryption_keys USING btree (subject_key, subject_value) WHERE (status = 'active'::text);

--
-- Name: event_tag_refs_lookup; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX event_tag_refs_lookup ON bc_@CONTEXT@.event_tag_refs USING btree (tag_id, event_type_name, sequence);

--
-- Name: events_by_correlation_id; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX events_by_correlation_id ON bc_@CONTEXT@.events USING btree (metadata_correlation_id) WHERE (metadata_correlation_id IS NOT NULL);

--
-- Name: events_by_type; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX events_by_type ON bc_@CONTEXT@.events USING btree (event_type_name, sequence);

--
-- Name: external_message_keys_created_at; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX external_message_keys_created_at ON bc_@CONTEXT@.external_message_keys USING btree (created_at);

--
-- Name: idempotency_keys_created_at; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX idempotency_keys_created_at ON bc_@CONTEXT@.idempotency_keys USING btree (created_at);

--
-- Name: parked_deliveries_by_target_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX parked_deliveries_by_target_order ON bc_@CONTEXT@.parked_deliveries USING btree (kind, target_bounded_context, target_command_type, first_failed_at, id) WHERE (kind = ANY (ARRAY['cross_context_route'::text, 'deadline'::text]));

--
-- Name: parked_deliveries_by_token_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX parked_deliveries_by_token_order ON bc_@CONTEXT@.parked_deliveries USING btree (access_token_id, kind, first_failed_at, id) WHERE ((access_token_id IS NOT NULL) AND (request_json ? 'payload'::text));

--
-- Name: parked_deliveries_occurrence_key; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE UNIQUE INDEX parked_deliveries_occurrence_key ON bc_@CONTEXT@.parked_deliveries USING btree (source, kind, identifier, COALESCE(access_token_id, ''::text));

--
-- Name: parked_deliveries_page_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX parked_deliveries_page_order ON bc_@CONTEXT@.parked_deliveries USING btree (first_failed_at DESC, id DESC);

--
-- Name: parked_delivery_tags_by_delivery; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX parked_delivery_tags_by_delivery ON bc_@CONTEXT@.parked_delivery_tags USING btree (delivery_id);

--
-- Name: parked_delivery_tags_by_target_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX parked_delivery_tags_by_target_order ON bc_@CONTEXT@.parked_delivery_tags USING btree (tag_key, tag_value, kind, target_bounded_context, target_command_type, first_failed_at, delivery_id) WHERE (kind = ANY (ARRAY['cross_context_route'::text, 'deadline'::text]));

--
-- Name: parked_delivery_tags_by_token_order; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX parked_delivery_tags_by_token_order ON bc_@CONTEXT@.parked_delivery_tags USING btree (tag_key, tag_value, access_token_id, kind, first_failed_at, delivery_id) WHERE (access_token_id IS NOT NULL);

--
-- Name: private_field_grants_by_grantee; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX private_field_grants_by_grantee ON bc_@CONTEXT@.private_field_grants USING btree (grantee_role_id, status);

--
-- Name: secret_grants_by_grantee; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX secret_grants_by_grantee ON bc_@CONTEXT@.secret_grants USING btree (grantee_role_id, status);

--
-- Name: secret_versions_by_name; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE INDEX secret_versions_by_name ON bc_@CONTEXT@.secret_versions USING btree (name, version DESC);

--
-- Name: secret_versions_unique_active; Type: INDEX; Schema: bc_@CONTEXT@; Owner: -
--

CREATE UNIQUE INDEX secret_versions_unique_active ON bc_@CONTEXT@.secret_versions USING btree (name) WHERE (status = 'active'::text);

--
-- Name: command_proposals command_proposals_sync_tags; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER command_proposals_sync_tags AFTER INSERT OR DELETE OR UPDATE ON bc_@CONTEXT@.command_proposals FOR EACH ROW EXECUTE FUNCTION bc_@CONTEXT@.sync_command_proposal_tags();

--
-- Name: command_types command_types_bump_registrations_generation; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER command_types_bump_registrations_generation AFTER INSERT OR DELETE ON bc_@CONTEXT@.command_types FOR EACH ROW EXECUTE FUNCTION bc_@CONTEXT@.bump_registrations_generation();

--
-- Name: command_types command_types_change_bumps_registrations_generation; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER command_types_change_bumps_registrations_generation AFTER UPDATE ON bc_@CONTEXT@.command_types FOR EACH ROW WHEN ((old.* IS DISTINCT FROM new.*)) EXECUTE FUNCTION bc_@CONTEXT@.bump_registrations_generation();

--
-- Name: event_tags event_tags_change; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER event_tags_change INSTEAD OF DELETE OR UPDATE ON bc_@CONTEXT@.event_tags FOR EACH ROW EXECUTE FUNCTION bc_@CONTEXT@.change_event_tag();

--
-- Name: event_types event_types_bump_registrations_generation; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER event_types_bump_registrations_generation AFTER INSERT OR DELETE ON bc_@CONTEXT@.event_types FOR EACH ROW EXECUTE FUNCTION bc_@CONTEXT@.bump_registrations_generation();

--
-- Name: event_types event_types_change_bumps_registrations_generation; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER event_types_change_bumps_registrations_generation AFTER UPDATE ON bc_@CONTEXT@.event_types FOR EACH ROW WHEN ((((to_jsonb(old.*) - 'schedule_position'::text) - 'last_fired_at'::text) IS DISTINCT FROM ((to_jsonb(new.*) - 'schedule_position'::text) - 'last_fired_at'::text))) EXECUTE FUNCTION bc_@CONTEXT@.bump_registrations_generation();

--
-- Name: events events_index_tags; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER events_index_tags AFTER INSERT ON bc_@CONTEXT@.events REFERENCING NEW TABLE AS new_events FOR EACH STATEMENT EXECUTE FUNCTION bc_@CONTEXT@.index_event_tags();

--
-- Name: parked_deliveries parked_deliveries_sync_tags; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER parked_deliveries_sync_tags AFTER INSERT OR DELETE OR UPDATE ON bc_@CONTEXT@.parked_deliveries FOR EACH ROW EXECUTE FUNCTION bc_@CONTEXT@.sync_parked_delivery_tags();

--
-- Name: event_types protect_existing_external_sources; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER protect_existing_external_sources AFTER INSERT OR UPDATE ON bc_@CONTEXT@.event_types FOR EACH ROW EXECUTE FUNCTION bc_@CONTEXT@.protect_existing_external_sources();

--
-- Name: events protect_external_source; Type: TRIGGER; Schema: bc_@CONTEXT@; Owner: -
--

CREATE TRIGGER protect_external_source BEFORE INSERT OR UPDATE ON bc_@CONTEXT@.events FOR EACH ROW WHEN (((new.origin_kind = 'external_triggered'::text) AND (new.origin_source_content IS DISTINCT FROM '[redacted]'::text))) EXECUTE FUNCTION bc_@CONTEXT@.protect_external_source();

--
-- Name: access_tokens access_tokens_command_type_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.access_tokens
    ADD CONSTRAINT access_tokens_command_type_name_fkey FOREIGN KEY (command_type_name) REFERENCES bc_@CONTEXT@.command_types(name);

--
-- Name: access_tokens access_tokens_event_type_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.access_tokens
    ADD CONSTRAINT access_tokens_event_type_name_fkey FOREIGN KEY (event_type_name) REFERENCES bc_@CONTEXT@.event_types(name);

--
-- Name: blob_pins blob_pins_blob_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.blob_pins
    ADD CONSTRAINT blob_pins_blob_id_fkey FOREIGN KEY (blob_id) REFERENCES bc_@CONTEXT@.blobs(id);

--
-- Name: blob_references blob_references_blob_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.blob_references
    ADD CONSTRAINT blob_references_blob_id_fkey FOREIGN KEY (blob_id) REFERENCES bc_@CONTEXT@.blobs(id);

--
-- Name: command_approval_policies command_approval_policies_command_type_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_approval_policies
    ADD CONSTRAINT command_approval_policies_command_type_name_fkey FOREIGN KEY (command_type_name) REFERENCES bc_@CONTEXT@.command_types(name);

--
-- Name: command_encryption_keys command_encryption_keys_command_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_encryption_keys
    ADD CONSTRAINT command_encryption_keys_command_id_fkey FOREIGN KEY (command_id) REFERENCES bc_@CONTEXT@.commands(id);

--
-- Name: command_encryption_keys command_encryption_keys_encryption_key_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_encryption_keys
    ADD CONSTRAINT command_encryption_keys_encryption_key_id_fkey FOREIGN KEY (encryption_key_id) REFERENCES bc_@CONTEXT@.encryption_keys(id);

--
-- Name: command_proposals command_proposals_command_external_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_proposals
    ADD CONSTRAINT command_proposals_command_external_id_fkey FOREIGN KEY (command_external_id) REFERENCES bc_@CONTEXT@.commands(external_id);

--
-- Name: command_proposals command_proposals_command_type_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_proposals
    ADD CONSTRAINT command_proposals_command_type_name_fkey FOREIGN KEY (command_type_name) REFERENCES bc_@CONTEXT@.command_types(name);

--
-- Name: command_proposals command_proposals_decided_by_role_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.command_proposals
    ADD CONSTRAINT command_proposals_decided_by_role_id_fkey FOREIGN KEY (decided_by_role_id) REFERENCES public.roles(id);

--
-- Name: commands commands_command_type_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.commands
    ADD CONSTRAINT commands_command_type_name_fkey FOREIGN KEY (command_type_name) REFERENCES bc_@CONTEXT@.command_types(name);

--
-- Name: event_encryption_keys event_encryption_keys_encryption_key_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.event_encryption_keys
    ADD CONSTRAINT event_encryption_keys_encryption_key_id_fkey FOREIGN KEY (encryption_key_id) REFERENCES bc_@CONTEXT@.encryption_keys(id);

--
-- Name: event_encryption_keys event_encryption_keys_event_sequence_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.event_encryption_keys
    ADD CONSTRAINT event_encryption_keys_event_sequence_fkey FOREIGN KEY (event_sequence) REFERENCES bc_@CONTEXT@.events(sequence);

--
-- Name: events events_event_type_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.events
    ADD CONSTRAINT events_event_type_name_fkey FOREIGN KEY (event_type_name) REFERENCES bc_@CONTEXT@.event_types(name);

--
-- Name: events events_origin_command_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.events
    ADD CONSTRAINT events_origin_command_id_fkey FOREIGN KEY (origin_command_id) REFERENCES bc_@CONTEXT@.commands(id);

--
-- Name: private_field_grants private_field_grants_command_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.private_field_grants
    ADD CONSTRAINT private_field_grants_command_id_fkey FOREIGN KEY (command_id) REFERENCES bc_@CONTEXT@.commands(id);

--
-- Name: private_field_grants private_field_grants_event_sequence_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.private_field_grants
    ADD CONSTRAINT private_field_grants_event_sequence_fkey FOREIGN KEY (event_sequence) REFERENCES bc_@CONTEXT@.events(sequence);

--
-- Name: private_field_grants private_field_grants_grantee_role_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.private_field_grants
    ADD CONSTRAINT private_field_grants_grantee_role_id_fkey FOREIGN KEY (grantee_role_id) REFERENCES public.roles(id);

--
-- Name: private_field_grants private_field_grants_grantor_role_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.private_field_grants
    ADD CONSTRAINT private_field_grants_grantor_role_id_fkey FOREIGN KEY (grantor_role_id) REFERENCES public.roles(id);

--
-- Name: projection_consumed_event_types projection_consumed_event_types_event_type_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_consumed_event_types
    ADD CONSTRAINT projection_consumed_event_types_event_type_name_fkey FOREIGN KEY (event_type_name) REFERENCES bc_@CONTEXT@.event_types(name);

--
-- Name: projection_consumed_event_types projection_consumed_event_types_projection_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_consumed_event_types
    ADD CONSTRAINT projection_consumed_event_types_projection_name_fkey FOREIGN KEY (projection_name) REFERENCES bc_@CONTEXT@.projections(name);

--
-- Name: projection_partition_progress projection_partition_progress_projection_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_partition_progress
    ADD CONSTRAINT projection_partition_progress_projection_name_fkey FOREIGN KEY (projection_name) REFERENCES bc_@CONTEXT@.projections(name);

--
-- Name: projection_rebuild_consumed_event_types projection_rebuild_consumed_event_t_projection_name_status_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_rebuild_consumed_event_types
    ADD CONSTRAINT projection_rebuild_consumed_event_t_projection_name_status_fkey FOREIGN KEY (projection_name, status) REFERENCES bc_@CONTEXT@.projection_rebuilds(projection_name, status);

--
-- Name: projection_rebuild_consumed_event_types projection_rebuild_consumed_event_types_event_type_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_rebuild_consumed_event_types
    ADD CONSTRAINT projection_rebuild_consumed_event_types_event_type_name_fkey FOREIGN KEY (event_type_name) REFERENCES bc_@CONTEXT@.event_types(name);

--
-- Name: projection_rebuild_state projection_rebuild_state_projection_name_status_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_rebuild_state
    ADD CONSTRAINT projection_rebuild_state_projection_name_status_fkey FOREIGN KEY (projection_name, status) REFERENCES bc_@CONTEXT@.projection_rebuilds(projection_name, status);

--
-- Name: projection_rebuilds projection_rebuilds_projection_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_rebuilds
    ADD CONSTRAINT projection_rebuilds_projection_name_fkey FOREIGN KEY (projection_name) REFERENCES bc_@CONTEXT@.projections(name);

--
-- Name: projection_state projection_state_projection_name_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.projection_state
    ADD CONSTRAINT projection_state_projection_name_fkey FOREIGN KEY (projection_name) REFERENCES bc_@CONTEXT@.projections(name);

--
-- Name: read_cursors read_cursors_token_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.read_cursors
    ADD CONSTRAINT read_cursors_token_id_fkey FOREIGN KEY (token_id) REFERENCES bc_@CONTEXT@.access_tokens(id);

--
-- Name: secret_grants secret_grants_grantee_role_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.secret_grants
    ADD CONSTRAINT secret_grants_grantee_role_id_fkey FOREIGN KEY (grantee_role_id) REFERENCES public.roles(id);

--
-- Name: secret_versions secret_versions_encryption_key_id_fkey; Type: FK CONSTRAINT; Schema: bc_@CONTEXT@; Owner: -
--

ALTER TABLE ONLY bc_@CONTEXT@.secret_versions
    ADD CONSTRAINT secret_versions_encryption_key_id_fkey FOREIGN KEY (encryption_key_id) REFERENCES bc_@CONTEXT@.encryption_keys(id);

--
--

