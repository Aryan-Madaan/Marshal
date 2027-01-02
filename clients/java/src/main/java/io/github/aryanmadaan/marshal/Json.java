package io.github.aryanmadaan.marshal;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The JSON this client needs, and no more. The standard library has none, and
 * plugging in the caller's library would let a lenient parser decide what
 * counts as "allow" and how approved arguments are written.
 *
 * <p>Values are {@code null}, {@link Boolean}, {@link String}, {@link Number},
 * {@link List} and {@link Map} with string keys. Reading gives {@link Long} or
 * {@link BigInteger} for integers and {@link BigDecimal} for other numbers.
 */
final class Json {
    static final int MAX_DEPTH = 64;
    static final int MAX_BYTES = 1 << 20;
    private static final int MAX_NUMBER = 4300;

    private Json() {}

    /** Text that is already JSON, written as it is. */
    record Raw(String json) {}

    /**
     * Writes a value. Refuses anything that would not reach the server exactly
     * as given, because approvals are bound to the exact arguments.
     */
    static String write(Object value) {
        StringBuilder out = new StringBuilder();
        write(out, value, 0);
        return out.toString();
    }

    private static void write(StringBuilder out, Object value, int depth) {
        if (depth > MAX_DEPTH) {
            throw new IllegalArgumentException("JSON is nested too deeply");
        }
        if (value == null || value instanceof Boolean) {
            out.append(value);
        } else if (value instanceof String text) {
            writeString(out, text);
        } else if (value instanceof Number number) {
            writeNumber(out, number);
        } else if (value instanceof Raw raw) {
            out.append(raw.json());
        } else if (value instanceof Map<?, ?> map) {
            out.append('{');
            String separator = "";
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof String key)) {
                    throw new IllegalArgumentException("JSON object keys must be strings");
                }
                out.append(separator);
                writeString(out, key);
                out.append(':');
                write(out, entry.getValue(), depth + 1);
                separator = ",";
            }
            out.append('}');
        } else if (value instanceof List<?> list) {
            out.append('[');
            String separator = "";
            for (Object item : list) {
                out.append(separator);
                write(out, item, depth + 1);
                separator = ",";
            }
            out.append(']');
        } else {
            // Sets have no stable order, and other objects have no one JSON form.
            throw new IllegalArgumentException(
                    "not a JSON value: " + value.getClass().getName() + " (use Map, List, String, Number or Boolean)");
        }
    }

    private static void writeNumber(StringBuilder out, Number number) {
        if (number instanceof Integer || number instanceof Long || number instanceof Short
                || number instanceof Byte || number instanceof BigInteger) {
            out.append(number);
        } else if (number instanceof Double || number instanceof Float) {
            if (!Double.isFinite(number.doubleValue())) {
                throw new IllegalArgumentException("JSON has no NaN or Infinity");
            }
            // Float.toString, not doubleValue(): 0.1f must stay 0.1.
            out.append(number);
        } else if (number instanceof BigDecimal decimal) {
            String text = decimal.toString();
            // The server reads a number with a point or exponent as a double.
            if (text.indexOf('.') >= 0 || text.indexOf('E') >= 0) {
                double held = decimal.doubleValue();
                if (!Double.isFinite(held) || BigDecimal.valueOf(held).compareTo(decimal) != 0) {
                    throw new IllegalArgumentException(
                            "the server would round this BigDecimal; send it as a String");
                }
            }
            out.append(text);
        } else {
            throw new IllegalArgumentException("unsupported number type: " + number.getClass().getName());
        }
    }

    private static void writeString(StringBuilder out, String text) {
        out.append('"');
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else if (Character.isSurrogate(c)) {
                // Encoding to UTF-8 would silently turn a lone surrogate into '?'.
                if (!Character.isHighSurrogate(c) || i + 1 >= text.length()
                        || !Character.isLowSurrogate(text.charAt(i + 1))) {
                    throw new IllegalArgumentException("string holds an unpaired surrogate");
                }
                out.append(c).append(text.charAt(++i));
            } else {
                out.append(c);
            }
        }
        out.append('"');
    }

    /**
     * Reads exactly one JSON document from UTF-8 bytes. Strict: no duplicate
     * keys, comments, trailing commas, NaN or trailing text. Errors never
     * quote the input.
     *
     * @throws IllegalArgumentException if the input is not such a document
     */
    static Object parse(byte[] bytes) {
        if (bytes.length > MAX_BYTES) {
            throw new IllegalArgumentException("JSON is larger than 1 MiB");
        }
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("JSON is not valid UTF-8");
        }
        Reader reader = new Reader(text);
        Object value = reader.value(0);
        reader.space();
        if (reader.at < text.length()) {
            throw reader.bad("text after the value");
        }
        return value;
    }

    private static final class Reader {
        private final String text;
        private int at;

        Reader(String text) {
            this.text = text;
        }

        IllegalArgumentException bad(String what) {
            return new IllegalArgumentException("invalid JSON at character " + at + ": " + what);
        }

        void space() {
            while (at < text.length() && " \t\r\n".indexOf(text.charAt(at)) >= 0) {
                at++;
            }
        }

        private char peek() {
            return at < text.length() ? text.charAt(at) : 0;
        }

        private boolean take(char c) {
            if (peek() != c) {
                return false;
            }
            at++;
            return true;
        }

        private void expect(char c) {
            if (!take(c)) {
                throw bad("expected '" + c + "'");
            }
        }

        Object value(int depth) {
            if (depth > MAX_DEPTH) {
                throw bad("nested too deeply");
            }
            space();
            return switch (peek()) {
                case '{' -> object(depth);
                case '[' -> array(depth);
                case '"' -> string();
                case 't' -> word("true", Boolean.TRUE);
                case 'f' -> word("false", Boolean.FALSE);
                case 'n' -> word("null", null);
                default -> number();
            };
        }

        private Object word(String word, Object value) {
            if (!text.startsWith(word, at)) {
                throw bad("unknown word");
            }
            at += word.length();
            return value;
        }

        private Map<String, Object> object(int depth) {
            at++;
            Map<String, Object> map = new LinkedHashMap<>();
            space();
            if (take('}')) {
                return map;
            }
            do {
                space();
                if (peek() != '"') {
                    throw bad("expected a key");
                }
                String key = string();
                if (map.containsKey(key)) {
                    throw bad("duplicate key");
                }
                space();
                expect(':');
                map.put(key, value(depth + 1));
                space();
            } while (take(','));
            expect('}');
            return map;
        }

        private List<Object> array(int depth) {
            at++;
            List<Object> list = new ArrayList<>();
            space();
            if (take(']')) {
                return list;
            }
            do {
                list.add(value(depth + 1));
                space();
            } while (take(','));
            expect(']');
            return list;
        }

        private String string() {
            at++;
            StringBuilder out = new StringBuilder();
            while (true) {
                if (at >= text.length()) {
                    throw bad("unterminated string");
                }
                char c = text.charAt(at++);
                if (c == '"') {
                    break;
                }
                if (c < 0x20) {
                    throw bad("control character in string");
                }
                out.append(c == '\\' ? escape() : c);
            }
            for (int i = 0; i < out.length(); i++) {
                if (Character.isSurrogate(out.charAt(i))) {
                    if (!Character.isHighSurrogate(out.charAt(i)) || i + 1 >= out.length()
                            || !Character.isLowSurrogate(out.charAt(i + 1))) {
                        throw bad("unpaired surrogate");
                    }
                    i++;
                }
            }
            return out.toString();
        }

        private char escape() {
            char c = peek();
            at++;
            return switch (c) {
                case '"', '\\', '/' -> c;
                case 'b' -> '\b';
                case 'f' -> '\f';
                case 'n' -> '\n';
                case 'r' -> '\r';
                case 't' -> '\t';
                case 'u' -> unicode();
                default -> throw bad("unknown escape");
            };
        }

        private char unicode() {
            int code = 0;
            for (int i = 0; i < 4; i++) {
                char c = peek();
                int digit = c < 128 ? Character.digit(c, 16) : -1;
                if (digit < 0) {
                    throw bad("bad \\u escape");
                }
                code = code * 16 + digit;
                at++;
            }
            return (char) code;
        }

        private boolean digits() {
            int start = at;
            while (peek() >= '0' && peek() <= '9') {
                at++;
            }
            return at > start;
        }

        private Number number() {
            int start = at;
            boolean whole = true;
            take('-');
            if (!take('0') && !digits()) {
                throw bad("expected a value");
            }
            if (take('.')) {
                whole = false;
                if (!digits()) {
                    throw bad("expected digits after the point");
                }
            }
            if (take('e') || take('E')) {
                whole = false;
                if (!take('+')) {
                    take('-');
                }
                if (!digits()) {
                    throw bad("expected an exponent");
                }
            }
            if (at - start > MAX_NUMBER) {
                throw bad("number is too long");
            }
            String number = text.substring(start, at);
            try {
                if (!whole) {
                    return new BigDecimal(number);
                }
                BigInteger integer = new BigInteger(number);
                if (integer.bitLength() < 64) {
                    return integer.longValue();
                }
                return integer;
            } catch (NumberFormatException e) {
                throw bad("number out of range");
            }
        }
    }
}
