package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.web.ApiException;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads the bodies of the v2 endpoints strictly. The reader used for v1 is left exactly as it is. Here:
 * <ul>
 * <li>a key that appears twice is an error (two parsers that disagree about which one counts is how an intermediary
 * and the server end up seeing different requests),</li>
 * <li>a field this server does not know is an error,</li>
 * <li>anything after the JSON value is an error, and so is an empty or {@code null} body.</li>
 * </ul>
 * Every failure is the same {@code 400 bad_request}, with no detail about what was wrong.
 */
@Component
public class V2Json {

    private final JsonMapper mapper = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    public <T> T read(String body, Class<T> type) {
        if (body == null || body.isBlank()) {
            throw ApiException.badRequest();
        }
        try {
            T value = mapper.readValue(body, type);
            if (value == null) {
                throw ApiException.badRequest();
            }
            return value;
        } catch (JacksonException e) {
            throw ApiException.badRequest();
        }
    }
}
