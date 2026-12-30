-- 0019: the subjects already in the ledger are kept as they read, not as their encoded words.
--
-- A header holds ASCII alone, so a Subject in Cyrillic travels as `=?UTF-8?B?0J/RgNC4...?=`
-- (RFC 2047), and the ledger kept that: the archive's listing showed it, and a search by a word
-- of it found nothing. The programs store the decoded text from this release on
-- (`src/maildivvy/lib/headers.py`, `subject_of`), and this reads the rows written before.
--
-- PostgreSQL knows most of the charsets mail is written in and not all of them. A word in
-- another one (ISO-2022-JP, UTF-7), one holding a byte its charset has nothing for, a NUL
-- among them, and one cut off at the end of a long subject stay as they are: the message's
-- file has the whole of it.
--
-- The functions are the session's own (`pg_temp`), and are gone with it.

-- the bytes of one encoded word, or NULL when its base64 is none
CREATE FUNCTION pg_temp.word_bytes(encoding text, written text) RETURNS bytea
    LANGUAGE plpgsql AS $$
BEGIN
    IF encoding IN ('B', 'b') THEN
        written := translate(written, ' =', '');   -- some mailers leave the padding out
        RETURN decode(rpad(written, (length(written) + 3) / 4 * 4, '='), 'base64');
    END IF;
    RETURN (SELECT coalesce(string_agg(
                       CASE WHEN run[1] LIKE '=_%' THEN decode(replace(run[1], '=', ''), 'hex')
                            ELSE convert_to(run[1], 'UTF8') END, ''::bytea ORDER BY n), ''::bytea)
              FROM regexp_matches(replace(written, '_', ' '),
                                  '(?:=[0-9A-Fa-f]{2})+|[^=]+|=', 'g') WITH ORDINALITY AS r (run, n));
EXCEPTION WHEN data_exception THEN
    RETURN NULL;
END;
$$;

-- bytes as text, or NULL when they are none in that charset
CREATE FUNCTION pg_temp.in_charset(held bytea, charset text) RETURNS text
    LANGUAGE plpgsql AS $$
BEGIN
    RETURN convert_from(held, charset);
EXCEPTION WHEN data_exception OR untranslatable_character OR undefined_function THEN
    RETURN NULL;
END;
$$;

CREATE FUNCTION pg_temp.subject_read(subject text) RETURNS text
    LANGUAGE plpgsql AS $$
DECLARE
    -- charset, a language nobody needs, how the bytes are written, and those
    word    constant text := '=\?([!-)+->@-~]{1,40})(?:\*[!->@-~]{0,40})?\?([BbQq])\?([ ->@-~]*)\?=';
    raw     constant text := left(subject, 16384);
    between constant text[] := regexp_split_to_array(raw, word);
    readable text := '';
    pending  bytea;        -- the bytes of the words before this one, not yet read,
    named    text;         -- the charset they are in,
    as_came  text;         -- and the words themselves, for when they cannot be
    parts    text[];
    charset  text;
    held     bytea;
    i        int := 0;
BEGIN
    FOR parts IN SELECT regexp_matches(raw, '(' || word || ')', 'g') LOOP
        i := i + 1;
        -- names mail gives to the wider charset that holds the named one, as `WIDER` there
        charset := CASE lower(parts[2])
                       WHEN 'us-ascii' THEN 'UTF8'
                       WHEN 'iso-8859-1' THEN 'WIN1252'
                       WHEN 'gb2312' THEN 'GB18030'
                       WHEN 'euc-kr' THEN 'UHC'
                       WHEN 'ks_c_5601-1987' THEN 'UHC'
                       ELSE upper(parts[2]) END;
        held := CASE WHEN pg_char_to_encoding(charset) >= 0
                     THEN pg_temp.word_bytes(parts[3], parts[4]) END;
        -- neighbours in one charset are read together: mailers cut a letter in two between them
        IF held IS NOT NULL AND charset = named AND between[i] !~ '\S' THEN
            pending := pending || held;
            as_came := as_came || between[i] || parts[1];
            CONTINUE;
        END IF;
        readable := readable || coalesce(pg_temp.in_charset(pending, named), as_came, '')
            || CASE WHEN named IS NULL OR held IS NULL OR between[i] ~ '\S' THEN between[i] ELSE '' END;
        pending := held;
        named   := CASE WHEN held IS NOT NULL THEN charset END;
        as_came := parts[1];
    END LOOP;
    readable := readable || coalesce(pg_temp.in_charset(pending, named), as_came, '') || between[i + 1];
    -- a word decodes to whatever its sender put in it, line ends and control characters too
    readable := regexp_replace(readable, '[\r\n]+', ' ', 'g');
    readable := regexp_replace(readable, '[\u0001-\u0008\u000B-\u001F\u007F-\u009F]', '', 'g');
    RETURN nullif(btrim(left(btrim(readable), 998)), '');
END;
$$;

UPDATE message SET subject = pg_temp.subject_read(subject) WHERE subject LIKE '%=?%?%?%?=%';

DROP FUNCTION pg_temp.subject_read(text);
DROP FUNCTION pg_temp.in_charset(bytea, text);
DROP FUNCTION pg_temp.word_bytes(text, text);
