package net.englandtechnologies.vaultapi.web;

/**
 * The only shape of an error response: {@code {"ok":false,"error":"<code>"}}.
 */
public record ErrorBody(boolean ok, String error) {

    public static ErrorBody of(String error) {
        return new ErrorBody(false, error);
    }
}
