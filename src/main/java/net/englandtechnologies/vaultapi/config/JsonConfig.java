package net.englandtechnologies.vaultapi.config;

import org.springframework.boot.jackson.autoconfigure.JsonMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.core.StreamReadFeature;

/**
 * Settings of the JSON reader every v1 endpoint uses.
 *
 * <p>A key that appears twice in a request body must be an error. Without this the reader was inconsistent: a repeated key of a
 * record's constructor was found only by accident (Jackson could not decide which value to give the constructor, and said so
 * with a "type definition error" that the framework answers with {@code 500 server_error}, as if the server were broken), while
 * a repeated key of anything else was silently resolved by taking the last one. Two JSON readers that disagree about which
 * duplicate counts is how an intermediary and the server come to see different requests, so the duplicate is now refused at the
 * parser, for every key, and the framework answers it as what it is, a malformed request: {@code 400 bad_request}.</p>
 *
 * <p>The v2 endpoints keep their own stricter reader ({@code V2Json}), which also refuses unknown fields.</p>
 */
@Configuration
public class JsonConfig {

    @Bean
    JsonMapperBuilderCustomizer refuseRepeatedKeys() {
        return builder -> builder.enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION);
    }
}
