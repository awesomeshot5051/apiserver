package net.englandtechnologies.vaultapi.auth;

import net.englandtechnologies.vaultapi.config.LoginV2Settings;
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

    private final LoginV2Settings settings;

    public V2Json(LoginV2Settings settings) {
        this.settings = settings;
    }

    /**
     * @throws ApiException not_found when the v2 login is off (checked before the body is looked at, so a server that does not
     *                      serve v2 answers every v2 request the same way whatever it contains), bad_request for any fault
     */
    public <T> T read(String body, Class<T> type) {
        if (!settings.active()) {
            throw ApiException.notFound();
        }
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
