/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.sling.xss.impl;

import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;

import java.io.StringReader;
import java.io.StringWriter;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

import jakarta.json.Json;
import jakarta.json.JsonReaderFactory;
import org.apache.commons.lang3.StringUtils;
import org.apache.sling.xss.ProtectionContext;
import org.apache.sling.xss.XSSAPI;
import org.apache.sling.xss.XSSFilter;
import org.jetbrains.annotations.NotNull;
import org.osgi.framework.Constants;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.owasp.encoder.Encode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xml.sax.InputSource;
import org.xml.sax.XMLReader;

@Component(
        service = XSSAPI.class,
        property = {Constants.SERVICE_VENDOR + "=The Apache Software Foundation"})
public class XSSAPIImpl implements XSSAPI {

    private final Logger LOGGER = LoggerFactory.getLogger(XSSAPIImpl.class);

    @Reference
    private XSSFilter xssFilter;

    private static final Pattern PATTERN_AUTO_DIMENSION = Pattern.compile("['\"]?auto['\"]?");

    /**
     * Character sequences that must never appear in a multi-line comment that is embedded inside a
     * {@code <script>} or {@code <style>} element (the context documented for
     * {@link org.apache.sling.xss.XSSAPI#getValidMultiLineComment(String, String)}): besides the
     * comment-end token itself, HTML raw-text parsing ends such an element at the first
     * case-insensitive {@code </script} / {@code </style} regardless of the JavaScript/CSS comment
     * state, and {@code <!--} / {@code -->} shift the tokenizer's script-data escape state.
     */
    private static final Pattern PATTERN_MULTI_LINE_COMMENT_BREAKOUT =
            Pattern.compile("\\*/|</script|</style|<!--|-->", Pattern.CASE_INSENSITIVE);

    private SAXParserFactory factory;

    private volatile JsonReaderFactory jsonReaderFactory;

    @Activate
    protected void activate() {
        factory = SAXParserFactory.newInstance();
        factory.setValidating(false);
        factory.setNamespaceAware(true);
        try {
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        } catch (Exception e) {
            LOGGER.error("SAX parser configuration error: " + e.getMessage(), e);
        }
        Map<String, Object> config = new HashMap<>();
        config.put("org.apache.johnzon.supports-comments", true);
        jsonReaderFactory = Json.createReaderFactory(config);
    }

    @Deactivate
    protected void deactivate() {
        factory = null;
        jsonReaderFactory = null;
    }

    // =============================================================================================
    // VALIDATORS
    //

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidInteger(String, int)
     */
    @Override
    public Integer getValidInteger(String integer, int defaultValue) {
        if (integer != null && integer.length() > 0) {
            try {
                int i = Integer.parseInt(integer.trim());
                if (i >= -2000000000 && i <= 2000000000) {
                    return i;
                }
            } catch (NumberFormatException e) {
                LOGGER.warn("Unable to get a valid integer from the input.");
                LOGGER.debug("Integer input: {}", integer, e);
            }
        }

        // fall through to default if empty, null, or validation failure
        return defaultValue;
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidLong(String, long)
     */
    @Override
    public Long getValidLong(String source, long defaultValue) {
        if (source != null && source.length() > 0) {
            try {
                long l = Long.parseLong(source.trim());
                if (l >= -9000000000000000000L && l <= 9000000000000000000L) {
                    return l;
                }
            } catch (NumberFormatException e) {
                LOGGER.warn("Unable to get a valid long from the input.");
                LOGGER.debug("Long input: {}", source, e);
            }
        }

        // fall through to default if empty, null, or validation failure
        return defaultValue;
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidDouble(String, double)
     */
    @Override
    public Double getValidDouble(String source, double defaultValue) {
        if (source != null && source.length() > 0) {
            try {
                double d = Double.parseDouble(source.trim());
                if (d >= 0d && d <= Double.MAX_VALUE && !Double.isNaN(d) && !Double.isInfinite(d)) {
                    return d;
                }
            } catch (NumberFormatException e) {
                LOGGER.warn("Unable to get a valid double from the input.");
                LOGGER.debug("Double input: {}", source, e);
            }
        }

        // fall through to default if empty, null, or validation failure
        return defaultValue;
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidDimension(String, String)
     */
    @Override
    public String getValidDimension(String dimension, String defaultValue) {
        if (dimension != null && dimension.length() > 0) {
            if (PATTERN_AUTO_DIMENSION.matcher(dimension).matches()) {
                return "\"auto\"";
            }

            try {
                int val = Integer.parseInt(dimension.trim());
                if (val >= -10000 && val <= 10000) {
                    return Integer.toString(val);
                }
            } catch (NumberFormatException e) {
                LOGGER.warn("Unable to get a valid dimension from the input.");
                LOGGER.debug("Dimension input: {}", dimension, e);
            }
        }

        // fall through to default if empty, null, or validation failure
        return defaultValue;
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidHref(String)
     */
    @Override
    @NotNull
    public String getValidHref(final String url) {
        if (StringUtils.isNotEmpty(url)) {
            // Percent-encode characters that are not allowed in unquoted
            // HTML attributes: ", ', >, <, ` and space. We don't encode =
            // since this would break links with query parameters.
            String encodedUrl = url.replace("\"", "%22")
                    .replace("'", "%27")
                    .replace(">", "%3E")
                    .replace("<", "%3C")
                    .replace("`", "%60")
                    .replace(" ", "%20");
            try {
                if (xssFilter.isValidHref(encodedUrl)) {
                    return encodedUrl;
                }
            } catch (Throwable t) {
                LOGGER.warn("Unable to validate URL.", t);
                LOGGER.debug("Passed URL: {}", url);
            }
        }
        // fall through to empty string
        return "";
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidJSToken(String, String)
     */
    @Override
    public String getValidJSToken(String token, String defaultValue) {
        if (token != null && token.length() > 0) {
            token = token.trim();
            String q = token.substring(0, 1);
            if (q.matches("['\"]") && token.endsWith(q)) {
                String literal = token.substring(1, token.length() - 1);
                return q + encodeForJSString(literal) + q;
            } else if (token.matches("[0-9a-zA-Z_$][0-9a-zA-Z_$.]*")) {
                return token;
            }
        }

        // fall through to default value
        return defaultValue;
    }

    private static final String NON_ASCII = "\\x00\\x08\\x0B\\x0C\\x0E-\\x1F";
    /**
     * http://www.w3.org/TR/css-syntax-3/#number-token-diagram
     * <p>
     * Must not be able to match the empty string and uses possessive quantifiers so that a
     * backtracking regex engine can never re-split a digit run between its sub-expressions: this
     * production is repeated inside {@link #FUNCTION}, and a nullable, ambiguous expression inside
     * a repetition is the classic exponential-backtracking (ReDoS) shape.
     */
    private static final String NUMBER = "[+-]?+(?:\\d++(?:\\.\\d*+)?+|\\.\\d++)(?:e[+-]?+\\d++)?+";
    /** http://www.w3.org/TR/css-syntax-3/#hex-digit-diagram */
    private static final String HEX_DIGITS = "#[0-9a-f]*";
    /** http://www.w3.org/TR/css-syntax-3/#ident-token-diagram */
    private static final String IDENTIFIER = "(?:--|-?[a-z_" + NON_ASCII + "])[\\w_\\-" + NON_ASCII + "]*";
    /**
     * http://www.w3.org/TR/css-syntax-3/#string-token-diagram
     * <p>
     * Deliberately stricter than the CSS grammar: quote characters of either kind (raw or
     * backslash-escaped), backslashes and the markup characters {@code <} and {@code >} are not
     * allowed inside the string at all. A validated style token may be emitted into a single- or
     * double-quoted {@code style} attribute or into a {@code <style>} element, and HTML parsing
     * ignores CSS escaping: a single-quoted CSS string containing a raw {@code "} (e.g. the token
     * {@code '" onmouseover="alert(1) '}) would otherwise close a double-quoted attribute, and
     * {@code </style>} inside a string would end the style element. The javascript-scheme guard
     * tolerates arbitrary embedded whitespace instead of at most one character.
     */
    private static final String STRING =
            "\"(?:(?!javascript\\s*:)[^\"'^\\\\\\n<>])*\"|'(?:(?!javascript\\s*:)[^\"'^\\\\\\n<>])*'";
    /** http://www.w3.org/TR/css-syntax-3/#dimension-token-diagram */
    private static final String DIMENSION = NUMBER + IDENTIFIER;
    /** http://www.w3.org/TR/css-syntax-3/#percentage-token-diagram */
    private static final String PERCENT = NUMBER + "%";
    /**
     * http://www.w3.org/TR/css-syntax-3/#function-token-diagram
     * <p>
     * Every iteration of the argument loop consumes at least one character and the quantifiers are
     * possessive, so matching cost stays linear even for inputs that never close the parenthesis.
     * The previous formulation nested nullable, ambiguous alternatives inside an unbounded
     * repetition, which let an unterminated token like {@code "z(" + "1" * 45} pin the CPU with
     * exponential backtracking.
     */
    private static final String FUNCTION =
            IDENTIFIER + "\\((?:[\\s,]*+(?:(?:" + NUMBER + ")|(?:" + IDENTIFIER + ")))*+[\\s,]*+\\)";
    /**
     * http://www.w3.org/TR/css-syntax-3/#url-unquoted-diagram
     * <p>
     * Exclude markup characters here as well: HTML parsing recognizes {@code </style>} even
     * inside an unquoted CSS URL.
     */
    private static final String URL_UNQUOTED = "[^\"'()<>^" + NON_ASCII + "]*";
    /** http://www.w3.org/TR/css-syntax-3/#url-token-diagram */
    private static final String URL = "url\\((?:(?:" + URL_UNQUOTED + ")|(?:" + STRING + "))\\)";
    /** composite regular expression for style token validation */
    private static final String CSS_TOKEN = "(?i)" // case insensitive
            + "(?:" + NUMBER + ")"
            + "|(?:" + DIMENSION + ")"
            + "|(?:" + PERCENT + ")"
            + "|(?:" + HEX_DIGITS + ")"
            + "|(?:" + IDENTIFIER + ")"
            + "|(?:" + STRING + ")"
            + "|(?:" + FUNCTION + ")"
            + "|(?:" + URL + ")";

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidStyleToken(String, String)
     */
    @Override
    public String getValidStyleToken(String token, String defaultValue) {
        if (token != null && token.length() > 0 && token.matches(CSS_TOKEN)) {
            return token;
        }

        return defaultValue;
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidCSSColor(String, String)
     */
    @Override
    public String getValidCSSColor(String color, String defaultColor) {
        if (color != null && color.length() > 0) {
            color = color.trim();
            /*
             * Avoid security implications by including only the characters required to specify colors in hex
             * or functional notation. Critical characters disallowed: x (as in expression(...)),
             * u (as in url(...)) and semi colon (as in escaping the context of the color value).
             */
            if (color.matches("(?i)[#a-fghlrs(+0-9-.%,) \\t\\n\\x0B\\f\\r]+")) {
                return color;
            }
            // named color values
            if (color.matches("(?i)[a-zA-Z \\t\\n\\x0B\\f\\r]+")) {
                return color;
            }
        }

        return defaultColor;
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidMultiLineComment(String, String)
     */
    @Override
    public String getValidMultiLineComment(String comment, String defaultComment) {
        if (comment != null
                && !PATTERN_MULTI_LINE_COMMENT_BREAKOUT.matcher(comment).find()) {
            return comment;
        }
        return defaultComment;
    }

    /**
     * Maximum object/array nesting depth accepted by {@link #getValidJSON(String, String)}.
     * <p>
     * The underlying JSON provider (Johnzon, via the {@code jakarta.json} API) parses nested
     * objects/arrays recursively and has no built-in nesting-depth limit, so a deeply nested document
     * (e.g. {@code "[[[[...]]]]"}) triggers an uncaught {@link StackOverflowError} instead of a
     * catchable parsing exception. {@link #exceedsMaxJsonNestingDepth(String, int)} rejects such input
     * before it reaches the parser.
     */
    private static final int MAX_JSON_NESTING_DEPTH = 1000;

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidJSON(String, String)
     */
    @Override
    public String getValidJSON(String json, String defaultJson) {
        if (json == null) {
            return getValidJSON(defaultJson, "");
        }
        json = json.trim();
        if ("".equals(json)) {
            return "";
        }
        if (exceedsMaxJsonNestingDepth(json, MAX_JSON_NESTING_DEPTH)) {
            LOGGER.warn("Rejecting JSON input that exceeds the maximum nesting depth of {}.", MAX_JSON_NESTING_DEPTH);
            return getValidJSON(defaultJson, "");
        }
        int curlyIx = json.indexOf("{");
        int straightIx = json.indexOf("[");
        if (curlyIx >= 0 && (curlyIx < straightIx || straightIx < 0)) {
            try {
                StringWriter output = new StringWriter();
                Json.createGenerator(output)
                        .write(jsonReaderFactory
                                .createReader(new StringReader(json))
                                .readObject())
                        .close();
                return escapeJsonForHtmlContext(output.getBuffer().toString());
            } catch (Exception e) {
                LOGGER.warn("Unable to get valid JSON from the input.", e);
                LOGGER.debug("JSON input:\n{}", json);
            }
        } else {
            try {
                StringWriter output = new StringWriter();
                Json.createGenerator(output)
                        .write(jsonReaderFactory
                                .createReader(new StringReader(json))
                                .readArray())
                        .close();
                return escapeJsonForHtmlContext(output.getBuffer().toString());
            } catch (Exception e) {
                LOGGER.warn("Unable to get valid JSON from the input.", e);
                LOGGER.debug("JSON input:\n{}", json);
            }
        }
        return getValidJSON(defaultJson, "");
    }

    /**
     * Escapes the characters that can break out of an HTML {@code <script>} element or an inline
     * event handler when serialized JSON is inlined during HTML composition: {@code <} (which would
     * otherwise allow {@code </script>} or {@code <!--} sequences inside string values) and the
     * JavaScript line terminators U+2028/U+2029. In serialized JSON these characters can only occur
     * inside string values, and each replacement is a JSON escape sequence for the same character,
     * so the returned string represents exactly the same JSON value.
     *
     * @param json a serialized JSON document
     * @return the equivalent JSON document, safe to inline in HTML script contexts
     */
    private static String escapeJsonForHtmlContext(@NotNull String json) {
        StringBuilder sb = new StringBuilder(json.length());
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            switch (c) {
                case '<':
                    sb.append("\\u003C");
                    break;
                case '\u2028':
                    sb.append("\\u2028");
                    break;
                case '\u2029':
                    sb.append("\\u2029");
                    break;
                default:
                    sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * Returns {@code true} if {@code json} contains an object/array nesting level deeper than
     * {@code maxDepth}. Only structural {@code {}}/{@code []} characters outside of string literals and
     * {@code //}/{@code /* *}{@code /} comments are counted (backslash-escaped quotes are tracked so a
     * string is not exited early), so a string value or comment that merely contains bracket characters
     * cannot trigger a false positive or mask real nesting - the {@code jsonReaderFactory} used by
     * {@link #getValidJSON(String, String)} is configured with {@code org.apache.johnzon.supports-comments},
     * so comments must be skipped here the same way the parser skips them. This is a cheap, non-validating
     * scan meant only to bound recursion depth before the input reaches the JSON parser; it does not
     * otherwise check that {@code json} is well-formed.
     *
     * @param json the serialized JSON document to scan
     * @param maxDepth the maximum accepted nesting depth
     * @return {@code true} if the nesting depth exceeds {@code maxDepth}
     */
    private static boolean exceedsMaxJsonNestingDepth(@NotNull String json, int maxDepth) {
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        boolean inLineComment = false;
        boolean inBlockComment = false;
        for (int i = 0; i < json.length(); i++) {
            char c = json.charAt(i);
            if (inLineComment) {
                if (c == '\n') {
                    inLineComment = false;
                }
                continue;
            }
            if (inBlockComment) {
                if (c == '*' && i + 1 < json.length() && json.charAt(i + 1) == '/') {
                    inBlockComment = false;
                    i++;
                }
                continue;
            }
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inString = false;
                }
                continue;
            }
            switch (c) {
                case '"':
                    inString = true;
                    break;
                case '/':
                    if (i + 1 < json.length() && json.charAt(i + 1) == '/') {
                        inLineComment = true;
                        i++;
                    } else if (i + 1 < json.length() && json.charAt(i + 1) == '*') {
                        inBlockComment = true;
                        i++;
                    }
                    break;
                case '{':
                case '[':
                    depth++;
                    if (depth > maxDepth) {
                        return true;
                    }
                    break;
                case '}':
                case ']':
                    depth--;
                    break;
                default:
                    break;
            }
        }
        return false;
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#getValidXML(String, String)
     */
    @Override
    public String getValidXML(String xml, String defaultXml) {
        if (xml == null) {
            return getValidXML(defaultXml, "");
        }
        xml = xml.trim();
        if ("".equals(xml)) {
            return "";
        }

        try {
            SAXParser parser = factory.newSAXParser();
            XMLReader reader = parser.getXMLReader();
            reader.parse(new InputSource(new StringReader(xml)));
            return xml;
        } catch (Exception e) {
            LOGGER.warn("Unable to get valid XML from the input.", e);
            LOGGER.debug("XML input:\n{}", xml);
        }
        return getValidXML(defaultXml, "");
    }

    // =============================================================================================
    // ENCODERS
    //

    /**
     * @see org.apache.sling.xss.XSSAPI#encodeForHTML(String)
     */
    @Override
    public String encodeForHTML(String source) {
        return source == null ? null : Encode.forHtml(source);
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#encodeForHTMLAttr(String)
     */
    @Override
    public String encodeForHTMLAttr(String source) {
        return source == null ? null : Encode.forHtmlAttribute(source);
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#encodeForXML(String)
     */
    @Override
    public String encodeForXML(String source) {
        return source == null ? null : Encode.forXml(source);
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#encodeForXMLAttr(String)
     */
    @Override
    public String encodeForXMLAttr(String source) {
        return source == null ? null : Encode.forXmlAttribute(source);
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#encodeForJSString(String)
     */
    @Override
    public String encodeForJSString(String source) {
        return source == null ? null : Encode.forJavaScript(source).replace("\\-", "\\u002D");
    }

    /**
     * @see org.apache.sling.xss.XSSAPI#encodeForCSSString(String)
     */
    @Override
    public String encodeForCSSString(String source) {
        return source == null ? null : Encode.forCssString(source);
    }

    // =============================================================================================
    // FILTERS
    //

    /**
     * @see org.apache.sling.xss.XSSAPI#filterHTML(String)
     */
    @Override
    @NotNull
    public String filterHTML(String source) {
        return xssFilter.filter(ProtectionContext.HTML_HTML_CONTENT, source);
    }
}
