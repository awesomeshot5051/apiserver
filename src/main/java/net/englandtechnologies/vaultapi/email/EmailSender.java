package net.englandtechnologies.vaultapi.email;

import net.englandtechnologies.vaultapi.config.VaultProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;

/**
 * Sends mail through the Resend HTTP API ({@code POST /emails} with a bearer key). Plain JDK HTTP client,
 * no extra library. The key is read from the file named in the configuration when the first mail is sent
 * and is never logged; a failure is logged as a status code only, never the key, the address or the text.
 *
 * <p>Without configuration {@link #available()} is false and nothing is ever sent.</p>
 */
@Component
public class EmailSender {

    private static final Logger log = LoggerFactory.getLogger(EmailSender.class);

    private final VaultProperties.Email config;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    private final JsonMapper mapper = JsonMapper.builder().build();
    private volatile String apiKey;

    public EmailSender(VaultProperties properties) {
        this.config = properties.email();
    }

    public boolean available() {
        return config.enabled() && notBlank(config.from()) && notBlank(config.apiKeyFile()) && endpointAllowed();
    }

    /**
     * Sends a plain text mail. Never throws: the future carries true if Resend accepted the message.
     */
    public CompletableFuture<Boolean> send(String to, String subject, String text) {
        if (!available()) {
            return CompletableFuture.completedFuture(false);
        }
        try {
            ObjectNode body = mapper.createObjectNode().put("from", config.from()).put("subject", subject).put("text", text);
            body.putArray("to").add(to);
            HttpRequest request = HttpRequest.newBuilder(URI.create(config.endpoint()))
                    .timeout(Duration.ofSeconds(15))
                    .header("Authorization", "Bearer " + key())
                    .header("Content-Type", "application/json")
                    .header("User-Agent", "etvaultguard-api")
                    .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8))
                    .build();
            return http.sendAsync(request, HttpResponse.BodyHandlers.discarding()).handle((response, error) -> {
                if (error != null) {
                    log.warn("Mail could not be sent: {}", error.getClass().getSimpleName());
                    return false;
                }
                boolean ok = response.statusCode() / 100 == 2;
                if (!ok) {
                    log.warn("Mail was refused by the mail service with status {}", response.statusCode());
                }
                return ok;
            });
        } catch (IOException | RuntimeException e) {
            log.warn("Mail could not be prepared: {}", e.getClass().getSimpleName());
            return CompletableFuture.completedFuture(false);
        }
    }

    private String key() throws IOException {
        String cached = apiKey;
        if (cached == null) {
            cached = Files.readString(Path.of(config.apiKeyFile()), StandardCharsets.UTF_8).trim();
            if (cached.isEmpty()) {
                throw new IOException("empty key file");
            }
            apiKey = cached;
        }
        return cached;
    }

    /**
     * The key travels in a header, so the endpoint must be https. Plain http is allowed only for the
     * loopback address, which is how the tests talk to a stand-in server.
     */
    private boolean endpointAllowed() {
        try {
            URI uri = URI.create(config.endpoint());
            if ("https".equalsIgnoreCase(uri.getScheme())) {
                return true;
            }
            return "http".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null
                    && InetAddress.getByName(uri.getHost()).isLoopbackAddress();
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }
}
