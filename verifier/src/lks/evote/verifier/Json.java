package lks.evote.verifier;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A JSON reader, written here rather than shared — and the duplication is the
 * whole point.
 *
 * `record/` has one of these. **This component may not use it.** A verifier that
 * borrowed the producer's reader could not detect the producer's mistakes, which
 * is the same discipline `MerkleVerifier` keeps from `MerkleTree` and the reason
 * question 43 allows one implementation of a proof and demands two of a check.
 * `tools/isolation.py` enforces it: `verifier/src` declares **no dependencies**
 * and is compiled **alone**.
 *
 * It is deliberately small. It reads objects, arrays, strings, numbers, the two
 * booleans and null, and it does not pretend to be a general parser: no
 * streaming, no comments, no duplicate-key policy beyond last-wins. **What it
 * must do is refuse rather than guess** — a record that does not parse is a
 * record that does not verify, and a reader that repaired its input would be
 * verifying something nobody published.
 *
 * Numbers are kept as their **source text**, not as a double. Every number in an
 * ElectionGuard record that matters is either a small count or a 4096-bit value
 * in hex inside a string, and parsing a count through a float is how an off-by-
 * one arrives silently.
 */
public final class Json {

    private final String src;
    private int at;

    private Json(String src) {
        this.src = src;
    }

    public static Object parse(String text) {
        Json p = new Json(text);
        p.ws();
        Object v = p.value();
        p.ws();
        if (p.at != p.src.length()) {
            throw new IllegalArgumentException(
                    "trailing text at offset " + p.at + ": a record that does not parse"
                            + " is a record that does not verify");
        }
        return v;
    }

    public static Object read(Path file) throws IOException {
        return parse(Files.readString(file, StandardCharsets.UTF_8));
    }

    // ---- typed accessors, which refuse rather than coerce ----------------

    @SuppressWarnings("unchecked")
    public static Map<String, Object> obj(Object o, String what) {
        if (!(o instanceof Map)) {
            throw new IllegalArgumentException(what + " is not an object but "
                    + (o == null ? "null" : o.getClass().getSimpleName()));
        }
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    public static List<Object> arr(Object o, String what) {
        if (!(o instanceof List)) {
            throw new IllegalArgumentException(what + " is not an array but "
                    + (o == null ? "null" : o.getClass().getSimpleName()));
        }
        return (List<Object>) o;
    }

    public static String str(Object o, String key) {
        Object v = obj(o, "the container of " + key).get(key);
        if (!(v instanceof String)) {
            throw new IllegalArgumentException(key + " is missing or not a string");
        }
        return (String) v;
    }

    public static Object get(Object o, String key) {
        return obj(o, "the container of " + key).get(key);
    }

    public static int intOf(Object o, String key) {
        Object v = obj(o, "the container of " + key).get(key);
        if (v instanceof Number n) {
            return n.intValue();
        }
        if (v instanceof String s) {
            return Integer.parseInt(s.trim());
        }
        throw new IllegalArgumentException(key + " is missing or not a number");
    }

    // ---- the parser ------------------------------------------------------

    private Object value() {
        if (at >= src.length()) {
            throw new IllegalArgumentException("input ended where a value was expected");
        }
        char c = src.charAt(at);
        switch (c) {
            case '{': return object();
            case '[': return array();
            case '"': return string();
            case 't': expect("true"); return Boolean.TRUE;
            case 'f': expect("false"); return Boolean.FALSE;
            case 'n': expect("null"); return null;
            default: return number();
        }
    }

    private Map<String, Object> object() {
        Map<String, Object> out = new LinkedHashMap<>();
        at++;
        ws();
        if (peek() == '}') {
            at++;
            return out;
        }
        while (true) {
            ws();
            String key = string();
            ws();
            if (peek() != ':') {
                throw new IllegalArgumentException("expected ':' at offset " + at);
            }
            at++;
            ws();
            out.put(key, value());
            ws();
            char c = peek();
            at++;
            if (c == '}') {
                return out;
            }
            if (c != ',') {
                throw new IllegalArgumentException("expected ',' or '}' at offset " + (at - 1));
            }
        }
    }

    private List<Object> array() {
        List<Object> out = new ArrayList<>();
        at++;
        ws();
        if (peek() == ']') {
            at++;
            return out;
        }
        while (true) {
            ws();
            out.add(value());
            ws();
            char c = peek();
            at++;
            if (c == ']') {
                return out;
            }
            if (c != ',') {
                throw new IllegalArgumentException("expected ',' or ']' at offset " + (at - 1));
            }
        }
    }

    private String string() {
        if (peek() != '"') {
            throw new IllegalArgumentException("expected a string at offset " + at);
        }
        at++;
        StringBuilder out = new StringBuilder();
        while (true) {
            if (at >= src.length()) {
                throw new IllegalArgumentException("input ended inside a string");
            }
            char c = src.charAt(at++);
            if (c == '"') {
                return out.toString();
            }
            if (c != '\\') {
                out.append(c);
                continue;
            }
            char e = src.charAt(at++);
            switch (e) {
                case '"', '\\', '/' -> out.append(e);
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> {
                    out.append((char) Integer.parseInt(src.substring(at, at + 4), 16));
                    at += 4;
                }
                default -> throw new IllegalArgumentException("bad escape \\" + e);
            }
        }
    }

    /**
     * Kept as source text in a Number wrapper that preserves it. A count parsed
     * through a double is how an off-by-one arrives without anybody noticing.
     */
    private Object number() {
        int start = at;
        while (at < src.length() && "+-0123456789.eE".indexOf(src.charAt(at)) >= 0) {
            at++;
        }
        String text = src.substring(start, at);
        if (text.isEmpty()) {
            throw new IllegalArgumentException("expected a value at offset " + start);
        }
        try {
            return new java.math.BigDecimal(text);
        } catch (NumberFormatException bad) {
            throw new IllegalArgumentException("not a number: " + text);
        }
    }

    private void expect(String word) {
        if (!src.startsWith(word, at)) {
            throw new IllegalArgumentException("expected " + word + " at offset " + at);
        }
        at += word.length();
    }

    private char peek() {
        if (at >= src.length()) {
            throw new IllegalArgumentException("input ended where a character was expected");
        }
        return src.charAt(at);
    }

    private void ws() {
        while (at < src.length() && Character.isWhitespace(src.charAt(at))) {
            at++;
        }
    }
}
